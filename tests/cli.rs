//! Binary-level integration tests: run the actual `sigma-harness`
//! executable (via CARGO_BIN_EXE) against a fixture directory and the
//! real blue-team-kit rules, asserting output shape and the exit-code
//! contract. NO_COLOR is set so assertions see plain text.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

fn harness(path: &Path, extra_args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_sigma-harness"))
        .arg(path)
        .args(extra_args)
        .env("NO_COLOR", "1")
        .output()
        .expect("binary should run")
}

fn stdout(output: &Output) -> String {
    String::from_utf8_lossy(&output.stdout).into_owned()
}

fn real_rules_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../../blue-team-kit/bluelab/detections")
}

/// One PASS, one SKIP, one ERROR — no FAIL is constructible from YAML
/// (the generator self-verifies), so the FAIL exit path is covered by
/// runner unit tests instead.
fn fixture_dir() -> tempfile::TempDir {
    let dir = tempfile::tempdir().expect("create tempdir");
    // Prefixes pin the sorted report order: pass, skip, error.
    std::fs::write(
        dir.path().join("1_pass.yml"),
        "detection:\n  selection:\n    EventID: 4688\n  condition: selection\n",
    )
    .expect("write fixture");
    std::fs::write(
        dir.path().join("2_skip.yml"),
        "detection:\n  sel_a:\n    EventID: 1\n  sel_b:\n    EventID: 2\n  condition: not (sel_a or sel_b)\n",
    )
    .expect("write fixture");
    std::fs::write(dir.path().join("3_error.yml"), "detection: [broken\n").expect("write fixture");
    dir
}

#[test]
fn default_exit_is_green_despite_skip_and_error_and_strict_is_red() {
    let dir = fixture_dir();

    let default_run = harness(dir.path(), &[]);
    assert!(
        default_run.status.success(),
        "SKIP+ERROR must not fail the build by default:\n{}",
        stdout(&default_run)
    );
    let text = stdout(&default_run);
    assert!(text.contains("[PASS] 1_pass.yml"));
    assert!(text.contains("[SKIP] 2_skip.yml --"));
    assert!(text.contains("[ERROR] 3_error.yml --"));
    assert!(text.contains("1 passed, 0 failed, 1 skipped, 1 errored, 3 total"));

    let strict_run = harness(dir.path(), &["--strict"]);
    assert!(
        !strict_run.status.success(),
        "--strict must flip SKIP/ERROR to non-zero"
    );
}

#[test]
fn json_output_parses_with_the_right_outcomes() {
    let dir = fixture_dir();
    let run = harness(dir.path(), &["--json"]);
    assert!(run.status.success());

    let parsed: serde_json::Value =
        serde_json::from_str(&stdout(&run)).expect("stdout must be valid JSON");
    let array = parsed.as_array().expect("top level is an array");
    assert_eq!(array.len(), 3);
    assert_eq!(array[0]["rule"], "1_pass.yml");
    assert_eq!(array[0]["outcome"], "pass");
    assert_eq!(array[0]["near_misses"], 1);
    assert_eq!(array[1]["outcome"], "skip");
    assert_eq!(array[2]["outcome"], "error");
    assert!(array[2]["detail"].as_str().is_some_and(|d| !d.is_empty()));
}

#[test]
fn missing_path_reports_and_exits_nonzero() {
    let run = harness(Path::new("/nonexistent/sigma/rules"), &[]);
    assert!(!run.status.success());
    assert!(String::from_utf8_lossy(&run.stderr).contains("[ERROR]"));
}

#[test]
fn real_rules_run_clean_and_classify_every_file() {
    let rules = real_rules_dir();

    // Human run: every file lands in one of the four buckets, and with
    // no FAILs the default exit is zero. Counts aren't pinned here (the
    // rule set changes); the end_to_end sweep pins the floor.
    let run = harness(&rules, &[]);
    let text = stdout(&run);
    assert!(
        run.status.success(),
        "no FAIL expected on the real packs:\n{text}"
    );
    assert!(text.contains("Result:"));

    let json_run = harness(&rules, &["--json"]);
    let parsed: serde_json::Value =
        serde_json::from_str(&stdout(&json_run)).expect("valid JSON");
    let array = parsed.as_array().expect("array");
    assert!(array.len() >= 37, "both packs should be picked up");
    for entry in array {
        let outcome = entry["outcome"].as_str().expect("outcome is a string");
        assert!(
            ["pass", "fail", "skip", "error"].contains(&outcome),
            "unexpected outcome {outcome}"
        );
    }
    // The known-limit rules (|re, |contains|all) are PARSE failures, so
    // per the taxonomy they surface as ERROR — visible, never silent,
    // and not conflated with a generator SKIP.
    assert!(text.contains("[ERROR]"));
}
