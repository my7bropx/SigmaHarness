//! sigma-harness CLI — batch a directory (or single file) of Sigma rules
//! through the harness and report a four-way outcome per rule.
//!
//! Usage:
//!   sigma-harness rules/
//!   sigma-harness rules/ --json
//!   sigma-harness rules/ --strict
//!
//! Exit code: non-zero only if any rule FAILs (a real detection-quality
//! problem). SKIP (generator declined) and ERROR (parse/IO) stay green
//! unless --strict is given. Output style matches the sibling validate-rs
//! tool in blue-team-kit.

use std::path::PathBuf;
use std::process::ExitCode;

use clap::Parser;

use sigma_harness::runner::{run_path, Outcome, RunnerError, Summary};

// ---------------------------------------------------------------------------
// CLI
// ---------------------------------------------------------------------------

#[derive(Parser, Debug)]
#[command(
    name = "sigma-harness",
    about = "Sigma detection test harness — generate self-verified events per rule and report PASS/FAIL/SKIP/ERROR"
)]
struct Args {
    /// Rules directory (recursed for .yml/.yaml) or a single rule file
    path: PathBuf,

    /// Emit a machine-readable JSON array of per-rule results instead of text
    #[arg(long)]
    json: bool,

    /// Also exit non-zero on SKIP or ERROR (default: only FAIL is red)
    #[arg(long)]
    strict: bool,
}

// ---------------------------------------------------------------------------
// ANSI colour helpers (same Gruvbox-ish palette as validate-rs)
// ---------------------------------------------------------------------------

fn is_tty() -> bool {
    std::env::var("NO_COLOR").is_err() && std::env::var("TERM").map(|t| t != "dumb").unwrap_or(true)
}

fn colour(code: &str, s: &str) -> String {
    if is_tty() {
        format!("\x1b[{code}m{s}\x1b[0m")
    } else {
        s.to_string()
    }
}
fn green(s: &str) -> String { colour("38;5;142", s) }
fn red(s: &str) -> String { colour("38;5;167", s) }
fn yellow(s: &str) -> String { colour("38;5;214", s) }
fn dim(s: &str) -> String { colour("2", s) }
fn bold(s: &str) -> String { colour("1", s) }

// ---------------------------------------------------------------------------
// main
// ---------------------------------------------------------------------------

fn main() -> ExitCode {
    let args = Args::parse();

    match run(&args) {
        Ok(summary) => {
            if summary.should_fail(args.strict) {
                ExitCode::FAILURE
            } else {
                ExitCode::SUCCESS
            }
        }
        Err(e) => {
            eprintln!("{} {e}", red("[ERROR]"));
            ExitCode::FAILURE
        }
    }
}

fn run(args: &Args) -> Result<Summary, RunnerError> {
    let summary = run_path(&args.path)?;

    if args.json {
        print_json(&summary);
    } else {
        print_report(args, &summary);
    }
    Ok(summary)
}

fn print_json(summary: &Summary) {
    match serde_json::to_string_pretty(summary) {
        Ok(json) => println!("{json}"),
        // Serialization of these plain structs can't realistically fail,
        // but the no-panic rule holds in the binary too.
        Err(e) => eprintln!("{} serializing results: {e}", red("[ERROR]")),
    }
}

fn print_report(args: &Args, summary: &Summary) {
    if summary.total() == 0 {
        println!("{}", yellow("No .yml/.yaml rules found -- nothing to do."));
        return;
    }

    println!(
        "{}",
        bold(&format!(
            "sigma-harness -- {} rule{} -- {}{}",
            summary.total(),
            if summary.total() == 1 { "" } else { "s" },
            args.path.display(),
            if args.strict { "  [STRICT]" } else { "" }
        ))
    );
    println!();

    for result in summary.results() {
        match result.outcome() {
            Outcome::Pass { near_misses } => println!(
                "{} {} ({near_misses} near-miss{})",
                green("[PASS]"),
                result.rule(),
                if *near_misses == 1 { "" } else { "es" }
            ),
            Outcome::Fail { detail } => {
                println!("{} {}", red("[FAIL]"), result.rule());
                println!("        {}", dim(detail));
            }
            Outcome::Skip { detail } => {
                println!("{} {} -- {detail}", dim("[SKIP]"), result.rule());
            }
            Outcome::Error { detail } => {
                println!("{} {} -- {detail}", yellow("[ERROR]"), result.rule());
            }
        }
    }

    println!();
    println!(
        "{}  {} passed, {} failed, {} skipped, {} errored, {} total",
        bold("Result:"),
        green(&summary.passed().to_string()),
        red(&summary.failed().to_string()),
        dim(&summary.skipped().to_string()),
        yellow(&summary.errored().to_string()),
        summary.total()
    );
}
