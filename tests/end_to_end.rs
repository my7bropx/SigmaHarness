//! End-to-end sweep: every rule in both blue-team-kit Sigma packs goes
//! through the full pipeline — parse -> generate -> re-verify through the
//! real matcher. This is the "test of what we have built": all layers
//! working together against real detection content, not hand-picked
//! samples.
//!
//! Every rule must land in one of two buckets:
//! - full round-trip: parses, generates, positive matches, near-misses
//!   don't (the generator self-verifies, but we re-check here anyway so
//!   this test doesn't depend on the generator keeping that promise);
//! - a KNOWN limitation: an error variant we deliberately don't support
//!   yet (unknown modifiers like `|re`/`|contains|all`, counted
//!   quantifiers, complex negation, ...).
//!
//! Anything else — an unexpected error, or worse a silent wrong verdict —
//! fails the sweep. The counts at the bottom are pinned so a regression
//! that quietly moves rules out of the round-trip bucket is caught.

use std::path::{Path, PathBuf};

use sigma_harness::{generate, matches, parse_rule_file, GenerationError, ParseError};

fn packs_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../../blue-team-kit/bluelab/detections")
}

fn collect_rules(dir: &Path, out: &mut Vec<PathBuf>) {
    let entries = std::fs::read_dir(dir)
        .unwrap_or_else(|e| panic!("cannot read {}: {e}", dir.display()));
    for entry in entries {
        let path = entry.expect("readable dir entry").path();
        if path.is_dir() {
            collect_rules(&path, out);
        } else if path.extension().is_some_and(|ext| ext == "yml") {
            out.push(path);
        }
    }
}

#[derive(Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Outcome {
    /// Parsed, generated, and every case re-verified with the right verdict.
    FullRoundTrip { near_misses: usize },
    /// A limitation we have deliberately not built yet.
    KnownLimit(&'static str),
}

fn run_pipeline(path: &Path) -> Result<Outcome, String> {
    let rule = match parse_rule_file(path) {
        Ok(rule) => rule,
        // Deliberate parse-layer limits (sessions 2a/2b scope decisions).
        Err(ParseError::UnknownModifier { modifier, .. }) => {
            return Ok(Outcome::KnownLimit(match modifier.as_str() {
                "re" => "modifier |re",
                "contains|all" => "modifier |contains|all",
                _ => "other unknown modifier",
            }));
        }
        Err(ParseError::UnknownToken { .. }) => {
            return Ok(Outcome::KnownLimit("condition token (e.g. counted `N of`)"));
        }
        Err(other) => return Err(format!("unexpected parse error: {other}")),
    };

    let cases = match generate(&rule) {
        Ok(cases) => cases,
        // Deliberate generator limits (session 3 scope decisions).
        Err(GenerationError::UnsupportedForNegation { .. }) => {
            return Ok(Outcome::KnownLimit("negation over complex expression"));
        }
        Err(GenerationError::CannotBreak { .. }) => {
            return Ok(Outcome::KnownLimit("no provable breaking value"));
        }
        Err(GenerationError::NegatedSelectionCollision { .. }) => {
            return Ok(Outcome::KnownLimit("filter overlaps positive fields"));
        }
        Err(other) => return Err(format!("unexpected generation error: {other}")),
    };

    // Independent re-verification — the sweep must not have to trust the
    // generator's internal self-checks.
    if !matches(&rule, cases.positive()) {
        return Err("positive event does not match its own rule".into());
    }
    for nm in cases.near_misses() {
        if matches(&rule, nm.event()) {
            return Err(format!(
                "near-miss breaking `{}` still matches the rule",
                nm.field()
            ));
        }
    }
    if cases.near_misses().is_empty() {
        return Err("round-trip produced zero near-misses".into());
    }
    Ok(Outcome::FullRoundTrip {
        near_misses: cases.near_misses().len(),
    })
}

#[test]
fn every_pack_rule_round_trips_or_hits_a_known_limit() {
    let mut rules = Vec::new();
    collect_rules(&packs_root(), &mut rules);
    rules.sort();
    assert!(
        rules.len() >= 37,
        "expected the two Sigma packs (37+ rules), found {}",
        rules.len()
    );

    let mut round_trips = 0usize;
    let mut known_limits: Vec<(String, &'static str)> = Vec::new();
    let mut failures: Vec<(String, String)> = Vec::new();

    for path in &rules {
        let name = path
            .strip_prefix(packs_root())
            .unwrap_or(path)
            .display()
            .to_string();
        match run_pipeline(path) {
            Ok(Outcome::FullRoundTrip { near_misses }) => {
                round_trips += 1;
                println!("PASS  {name} ({near_misses} near-misses)");
            }
            Ok(Outcome::KnownLimit(limit)) => {
                println!("SKIP  {name} — {limit}");
                known_limits.push((name, limit));
            }
            Err(reason) => {
                println!("FAIL  {name} — {reason}");
                failures.push((name, reason));
            }
        }
    }

    println!(
        "\nsweep: {} rules, {round_trips} full round-trips, {} known limits, {} failures",
        rules.len(),
        known_limits.len(),
        failures.len()
    );

    assert!(
        failures.is_empty(),
        "rules with unexpected errors or wrong verdicts:\n{}",
        failures
            .iter()
            .map(|(name, reason)| format!("  {name}: {reason}"))
            .collect::<Vec<_>>()
            .join("\n")
    );

    // Pinned coverage floor: if a change silently pushes rules from the
    // round-trip bucket into a "known limit", this fails and the pin (or
    // the regression) has to be dealt with consciously.
    // As of session 3: 34 of 37 pack rules fully round-trip; the 3 known
    // limits are `|re` (1 rule) and `|contains|all` (2 rules).
    assert!(
        round_trips >= 34,
        "full round-trips regressed: {round_trips} (expected >= 34)"
    );
}
