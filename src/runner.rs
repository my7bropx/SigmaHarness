//! The batch runner: walk a path of Sigma rules, push each through
//! parse -> generate -> independent re-verification, and classify into a
//! FOUR-way outcome. The four states mean different things and are never
//! collapsed:
//!
//! - [`Outcome::Pass`]  — generated and verified: positive matched, every
//!   near-miss didn't.
//! - [`Outcome::Fail`]  — a real detection-quality problem: an emitted
//!   case got the wrong verdict, or the generator's own self-verification
//!   tripped (generation and matching disagreed). Because the generator
//!   self-verifies, a Fail from well-formed YAML implies a matcher or
//!   generator regression — exactly what CI must catch.
//! - [`Outcome::Skip`]  — the generator DECLINED (unsupported negation,
//!   conflicting constraints, no provable breaking value, ...). The
//!   detection isn't wrong; the tool couldn't test it. Reason carried.
//! - [`Outcome::Error`] — the file couldn't be read or parsed. Reason
//!   carried.
//!
//! Exit-code policy lives in [`Summary::should_fail`]: by default only
//! Fail turns the build red; `strict` extends that to Skip and Error.

use std::path::{Path, PathBuf};

use serde::Serialize;
use thiserror::Error;

use crate::generate::{generate, GeneratedCases, GenerationError};
use crate::matcher::matches;
use crate::parse::parse_rule_file;

/// Errors from the runner itself (the walk, not per-rule problems —
/// those become [`Outcome::Error`] entries instead).
#[derive(Debug, Error)]
pub enum RunnerError {
    #[error("path `{path}` does not exist or is not a file/directory")]
    NotFound { path: String },

    #[error("cannot read directory `{path}`: {source}")]
    Walk {
        path: String,
        source: std::io::Error,
    },
}

/// The four-way outcome. Serialized flat into the JSON results, tagged
/// by an `outcome` field: `{"outcome":"pass","near_misses":2}`,
/// `{"outcome":"skip","detail":"..."}`, etc.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
#[serde(tag = "outcome", rename_all = "lowercase")]
pub enum Outcome {
    Pass { near_misses: usize },
    Fail { detail: String },
    Skip { detail: String },
    Error { detail: String },
}

/// One rule's result. `rule` is the path relative to the run root.
#[derive(Debug, Clone, Serialize)]
pub struct RuleResult {
    rule: String,
    #[serde(flatten)]
    outcome: Outcome,
}

impl RuleResult {
    pub fn rule(&self) -> &str {
        &self.rule
    }

    pub fn outcome(&self) -> &Outcome {
        &self.outcome
    }
}

/// All results of one run, in stable (sorted-path) order.
#[derive(Debug, Clone, Serialize)]
#[serde(transparent)]
pub struct Summary {
    results: Vec<RuleResult>,
}

impl Summary {
    pub fn results(&self) -> &[RuleResult] {
        &self.results
    }

    pub fn passed(&self) -> usize {
        self.count(|o| matches!(o, Outcome::Pass { .. }))
    }

    pub fn failed(&self) -> usize {
        self.count(|o| matches!(o, Outcome::Fail { .. }))
    }

    pub fn skipped(&self) -> usize {
        self.count(|o| matches!(o, Outcome::Skip { .. }))
    }

    pub fn errored(&self) -> usize {
        self.count(|o| matches!(o, Outcome::Error { .. }))
    }

    pub fn total(&self) -> usize {
        self.results.len()
    }

    fn count(&self, pred: impl Fn(&Outcome) -> bool) -> usize {
        self.results.iter().filter(|r| pred(&r.outcome)).count()
    }

    /// The exit-code contract. Default: only a Fail turns the build red —
    /// a tooling gap (Skip) or an unparseable file (Error) is not a
    /// detection regression, and red CI for those trains people to
    /// ignore red. `strict` makes Skip and Error red too.
    pub fn should_fail(&self, strict: bool) -> bool {
        if strict {
            self.failed() > 0 || self.skipped() > 0 || self.errored() > 0
        } else {
            self.failed() > 0
        }
    }
}

/// Runs every rule under `root` (a single file, or a directory walked
/// recursively for `.yml`/`.yaml`) through the pipeline.
pub fn run_path(root: &Path) -> Result<Summary, RunnerError> {
    let mut files = Vec::new();
    if root.is_file() {
        files.push(root.to_path_buf());
    } else if root.is_dir() {
        collect_rule_files(root, &mut files)?;
        files.sort();
    } else {
        return Err(RunnerError::NotFound {
            path: root.display().to_string(),
        });
    }

    let results = files
        .iter()
        .map(|path| RuleResult {
            rule: display_path(root, path),
            outcome: classify_file(path),
        })
        .collect();
    Ok(Summary { results })
}

fn collect_rule_files(dir: &Path, out: &mut Vec<PathBuf>) -> Result<(), RunnerError> {
    let entries = std::fs::read_dir(dir).map_err(|source| RunnerError::Walk {
        path: dir.display().to_string(),
        source,
    })?;
    for entry in entries {
        let entry = entry.map_err(|source| RunnerError::Walk {
            path: dir.display().to_string(),
            source,
        })?;
        let path = entry.path();
        if path.is_dir() {
            collect_rule_files(&path, out)?;
        } else if path
            .extension()
            .is_some_and(|ext| ext == "yml" || ext == "yaml")
        {
            out.push(path);
        }
    }
    Ok(())
}

fn display_path(root: &Path, path: &Path) -> String {
    path.strip_prefix(root)
        .unwrap_or(path)
        .display()
        .to_string()
}

fn classify_file(path: &Path) -> Outcome {
    match parse_rule_file(path) {
        Ok(rule) => classify_generation(&rule, generate(&rule)),
        Err(e) => Outcome::Error {
            detail: error_chain(&e),
        },
    }
}

/// Classifies a generation attempt, re-verifying every emitted case
/// through the real matcher — the runner does not have to trust the
/// generator's internal self-checks.
pub(crate) fn classify_generation(
    rule: &crate::condition::Rule,
    generated: Result<GeneratedCases, GenerationError>,
) -> Outcome {
    let cases = match generated {
        Ok(cases) => cases,
        // The generator caught itself disagreeing with the matcher:
        // that IS the detection-quality alarm, not a tooling gap.
        Err(GenerationError::SelfVerification { detail }) => {
            return Outcome::Fail {
                detail: format!("generation/matching disagreed: {detail}"),
            }
        }
        // Every other decline: the rule wasn't testable, reason carried.
        Err(e) => {
            return Outcome::Skip {
                detail: e.to_string(),
            }
        }
    };

    if !matches(rule, cases.positive()) {
        return Outcome::Fail {
            detail: "positive event does not match its own rule".into(),
        };
    }
    for nm in cases.near_misses() {
        if matches(rule, nm.event()) {
            return Outcome::Fail {
                detail: format!(
                    "near-miss breaking `{}` (selection `{}`) still matches",
                    nm.field(),
                    nm.selection()
                ),
            };
        }
    }
    Outcome::Pass {
        near_misses: cases.near_misses().len(),
    }
}

/// Flattens an error and its source chain into one line, so an Outcome
/// detail like "invalid YAML" carries the underlying parser message too.
fn error_chain(err: &dyn std::error::Error) -> String {
    let mut text = err.to_string();
    let mut source = err.source();
    while let Some(cause) = source {
        text.push_str(": ");
        text.push_str(&cause.to_string());
        source = cause.source();
    }
    text
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::event::LogEvent;
    use crate::parse::parse_rule_str;

    const PASS_RULE: &str = r#"
detection:
  selection:
    EventID: 4688
    CommandLine|contains: '-EncodedCommand'
  condition: selection
"#;

    const SKIP_NEGATION_RULE: &str = r#"
detection:
  sel_a:
    EventID: 1
  sel_b:
    EventID: 2
  condition: not (sel_a or sel_b)
"#;

    const SKIP_CONFLICT_RULE: &str = r#"
detection:
  sel_a:
    User: 'alice'
  sel_b:
    User: 'bob'
  condition: sel_a and sel_b
"#;

    const ERROR_RULE: &str = "detection: [this is not\n  a: valid sigma rule\n";

    fn fixture_dir() -> tempfile::TempDir {
        let dir = tempfile::tempdir().expect("create tempdir");
        let write = |name: &str, body: &str| {
            std::fs::write(dir.path().join(name), body).expect("write fixture");
        };
        write("a_pass.yml", PASS_RULE);
        write("b_skip_negation.yml", SKIP_NEGATION_RULE);
        write("c_skip_conflict.yaml", SKIP_CONFLICT_RULE);
        write("d_error.yml", ERROR_RULE);
        write("ignored.txt", "not a rule");
        dir
    }

    #[test]
    fn fixture_dir_classifies_each_outcome_and_counts_add_up() {
        let dir = fixture_dir();
        let summary = run_path(dir.path()).expect("run should succeed");

        assert_eq!(summary.total(), 4, "ignored.txt must not be picked up");
        assert_eq!(summary.passed(), 1);
        assert_eq!(summary.failed(), 0);
        assert_eq!(summary.skipped(), 2);
        assert_eq!(summary.errored(), 1);

        let outcomes: Vec<(&str, &Outcome)> = summary
            .results()
            .iter()
            .map(|r| (r.rule(), r.outcome()))
            .collect();
        assert!(matches!(outcomes[0], ("a_pass.yml", Outcome::Pass { near_misses: 2 })));
        assert!(matches!(outcomes[1], ("b_skip_negation.yml", Outcome::Skip { .. })));
        assert!(matches!(outcomes[2], ("c_skip_conflict.yaml", Outcome::Skip { .. })));
        assert!(matches!(outcomes[3], ("d_error.yml", Outcome::Error { .. })));

        // Skip/Error must carry their reasons.
        for r in summary.results() {
            match r.outcome() {
                Outcome::Skip { detail } | Outcome::Error { detail } => {
                    assert!(!detail.is_empty(), "{} lost its reason", r.rule());
                }
                _ => {}
            }
        }
    }

    #[test]
    fn single_file_path_works() {
        let dir = fixture_dir();
        let summary = run_path(&dir.path().join("a_pass.yml")).expect("run should succeed");
        assert_eq!(summary.total(), 1);
        assert_eq!(summary.passed(), 1);
    }

    #[test]
    fn missing_path_is_a_runner_error() {
        let err = run_path(Path::new("/nonexistent/sigma/rules")).expect_err("must fail");
        assert!(matches!(err, RunnerError::NotFound { .. }));
    }

    #[test]
    fn self_verification_decline_classifies_as_fail_not_skip() {
        let rule = parse_rule_str(PASS_RULE).expect("rule should parse");
        let outcome = classify_generation(
            &rule,
            Err(GenerationError::SelfVerification {
                detail: "injected".into(),
            }),
        );
        assert!(matches!(outcome, Outcome::Fail { .. }));
    }

    #[test]
    fn lying_cases_are_caught_by_independent_reverification() {
        let rule = parse_rule_str(PASS_RULE).expect("rule should parse");

        // A "positive" that doesn't match: empty event.
        let outcome = classify_generation(
            &rule,
            Ok(GeneratedCases::from_parts(LogEvent::new(), vec![])),
        );
        assert!(
            matches!(outcome, Outcome::Fail { ref detail } if detail.contains("positive")),
            "got {outcome:?}"
        );

        // A "near-miss" that still matches: identical to a real positive.
        let real = generate(&rule).expect("generation should succeed");
        let lying_near_miss = crate::generate::NearMiss::from_parts(
            real.positive().clone(),
            "selection".into(),
            "EventID".into(),
        );
        let outcome = classify_generation(
            &rule,
            Ok(GeneratedCases::from_parts(
                real.positive().clone(),
                vec![lying_near_miss],
            )),
        );
        assert!(
            matches!(outcome, Outcome::Fail { ref detail } if detail.contains("EventID")),
            "got {outcome:?}"
        );
    }

    #[test]
    fn exit_code_contract() {
        let dir = fixture_dir();
        let summary = run_path(dir.path()).expect("run should succeed");

        // Skips + an error present, no fail: green by default, red on strict.
        assert!(!summary.should_fail(false));
        assert!(summary.should_fail(true));

        // Inject a fail: red under both.
        let mut results = summary.results().to_vec();
        results.push(RuleResult {
            rule: "injected_fail.yml".into(),
            outcome: Outcome::Fail { detail: "injected".into() },
        });
        let with_fail = Summary { results };
        assert!(with_fail.should_fail(false));
        assert!(with_fail.should_fail(true));

        // Pass-only set: green under both.
        let pass_only = Summary {
            results: vec![RuleResult {
                rule: "ok.yml".into(),
                outcome: Outcome::Pass { near_misses: 2 },
            }],
        };
        assert!(!pass_only.should_fail(false));
        assert!(!pass_only.should_fail(true));
    }

    #[test]
    fn json_serialization_matches_the_documented_shape() {
        let dir = fixture_dir();
        let summary = run_path(dir.path()).expect("run should succeed");
        let json = serde_json::to_string(&summary).expect("serialize");
        let parsed: serde_json::Value = serde_json::from_str(&json).expect("round-trip");

        let array = parsed.as_array().expect("top level is an array");
        assert_eq!(array.len(), 4);
        assert_eq!(array[0]["rule"], "a_pass.yml");
        assert_eq!(array[0]["outcome"], "pass");
        assert_eq!(array[0]["near_misses"], 2);
        assert_eq!(array[1]["outcome"], "skip");
        assert!(array[1]["detail"].as_str().is_some_and(|d| !d.is_empty()));
        assert_eq!(array[3]["outcome"], "error");
    }
}
