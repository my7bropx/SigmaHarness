//! Matching core for a Sigma detection test harness.
//!
//! This crate covers the matching layer — a schema-agnostic [`LogEvent`],
//! a condition model (named [`Selection`]s combined by a [`ConditionExpr`]
//! tree into a [`Rule`]), and the [`matches`] function — plus a YAML
//! parsing layer ([`parse_rule_str`], [`parse_rule_file`]) supporting the
//! Sigma condition grammar: `and`/`or`/`not` with standard precedence,
//! parentheses, and `1 of` / `all of` over `them` or name wildcards.
//! On top sits the [`generate`] module: self-verified synthetic events
//! that should match a rule, plus near-misses that shouldn't.

#![forbid(unsafe_code)]

pub mod condition;
pub mod error;
pub mod event;
pub mod generate;
pub mod matcher;
pub mod parse;
pub mod runner;

pub use condition::{ConditionError, ConditionExpr, FieldMatch, MatchOp, Rule, Selection};
pub use error::Error;
pub use event::{FieldValue, LogEvent};
pub use generate::{generate, GeneratedCases, GenerationError, NearMiss};
pub use matcher::matches;
pub use parse::{parse_rule_file, parse_rule_str, ParseError};
pub use runner::{run_path, Outcome, RuleResult, RunnerError, Summary};

/// Convenience alias for results using the crate-level [`Error`].
pub type Result<T> = std::result::Result<T, Error>;

#[cfg(test)]
mod tests {
    use super::*;

    // Proves the crate-level Error aggregates module errors via `?`.
    #[test]
    fn condition_error_converts_into_crate_error() {
        fn build() -> Result<FieldMatch> {
            Ok(FieldMatch::new("EventID", MatchOp::Contains, 4688i64)?)
        }
        let err = build().expect_err("int operand for Contains should fail");
        assert!(matches!(err, Error::Condition(_)));
    }
}
