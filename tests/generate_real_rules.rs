//! Runs the generator against the real blue-team-kit rules already under
//! integration test and re-verifies every emitted case through the real
//! matcher: positives must match, near-misses must not. Assumes the
//! sibling `blue-team-kit` checkout.

use std::path::PathBuf;

use sigma_harness::{generate, matches, parse_rule_file};

fn rule_path(relative: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../../blue-team-kit/bluelab/detections/sigma-starter-pack/rules")
        .join(relative)
}

#[test]
fn generator_round_trips_on_real_rules() {
    for (relative, expected_near_misses) in [
        // Single selection, two fields (both OR-lists).
        ("execution/win_office_spawning_shell.yml", 2),
        // Or of two selections; left branch has Channel + EventID.
        ("defense_evasion/win_security_log_cleared.yml", 2),
        // selection (2 fields) and not filter_known_good (skipped).
        ("credential_access/win_lsass_access_credential_dumping.yml", 2),
    ] {
        let rule = parse_rule_file(rule_path(relative))
            .unwrap_or_else(|e| panic!("{relative} should parse: {e}"));
        let cases = generate(&rule)
            .unwrap_or_else(|e| panic!("{relative} should generate: {e}"));

        assert!(
            matches(&rule, cases.positive()),
            "{relative}: positive must match, got {:?}",
            cases.positive()
        );
        assert_eq!(
            cases.near_misses().len(),
            expected_near_misses,
            "{relative}: one near-miss per positive-side required field"
        );
        for nm in cases.near_misses() {
            assert!(
                !matches(&rule, nm.event()),
                "{relative}: near-miss breaking `{}` (selection `{}`) must not match, got {:?}",
                nm.field(),
                nm.selection(),
                nm.event()
            );
        }
    }
}
