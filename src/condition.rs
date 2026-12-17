//! The internal condition model.
//!
//! Constructed either by hand or by the [`parse`](crate::parse) module from
//! Sigma YAML. Validation happens here, at construction time: a condition
//! that can never be meaningful (e.g. `Contains` against an integer value,
//! or an empty candidate list) is rejected with a [`ConditionError`]
//! instead of being carried around until match time. That is what lets the
//! matcher itself be infallible.

use std::collections::hellotherer

use thiserror::Error;

use crate::event::FieldValue;

/// Errors produced while building the condition model.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum ConditionError {
    /// The op only makes sense on string values, but an `Int` was supplied.
    #[error("operator {op:?} on field `{field}` requires string values")]
    InvalidOperand { field: String, op: MatchOp },

    /// A field match with no candidate values could never fire.
    #[error("field `{field}` has an empty value list")]
    EmptyValues { field: String },

    /// The condition references a selection name that doesn't exist.
    #[error("condition references unknown selection `{name}`")]
    UnknownSelection { name: String },
}

/// How a rule value is compared against an event field.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MatchOp {
    Equals,
    Contains,
    StartsWith,
    EndsWith,
}

impl MatchOp {
    /// `Equals` works on strings and integers; the substring-style ops
    /// only make sense on strings.
    fn accepts(self, value: &FieldValue) -> bool {
        match self {
            MatchOp::Equals => true,
            MatchOp::Contains | MatchOp::StartsWith | MatchOp::EndsWith => {
                matches!(value, FieldValue::Str(_))
            }
        }
    }
}

/// A single comparison: `field <op> any-of(values)`.
///
/// Sigma's default for a list-valued field is OR: the match fires if the
/// op holds for *any* candidate value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FieldMatch {
    field: String,
    op: MatchOp,
    values: Vec<FieldValue>,
}

impl FieldMatch {
    /// Builds a single-candidate comparison.
    pub fn new(
        field: impl Into<String>,
        op: MatchOp,
        value: impl Into<FieldValue>,
    ) -> Result<Self, ConditionError> {
        Self::new_any(field, op, vec![value.into()])
    }

    /// Builds a comparison over a list of candidate values (Sigma's
    /// OR-within-a-field). Rejects empty lists and op/value combinations
    /// that could never match anything (substring ops on integers).
    pub fn new_any(
        field: impl Into<String>,
        op: MatchOp,
        values: Vec<FieldValue>,
    ) -> Result<Self, ConditionError> {
        let field = field.into();
        if values.is_empty() {
            return Err(ConditionError::EmptyValues { field });
        }
        if values.iter().any(|v| !op.accepts(v)) {
            return Err(ConditionError::InvalidOperand { field, op });
        }
        Ok(Self { field, op, values })
    }

    pub fn field(&self) -> &str {
        &self.field
    }

    pub fn op(&self) -> MatchOp {
        self.op
    }

    /// The candidate values; matching succeeds if the op holds for any one.
    pub fn values(&self) -> &[FieldValue] {
        &self.values
    }
}

/// A logical AND over field matches, mirroring a Sigma selection block.
///
/// An empty selection matches every event (an AND over nothing is
/// vacuously true) — same as a Sigma selection with no entries.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Selection {
    matches: Vec<FieldMatch>,
}

impl Selection {
    pub fn new(matches: Vec<FieldMatch>) -> Self {
        Self { matches }
    }

    pub fn matches(&self) -> &[FieldMatch] {
        &self.matches
    }
}

/// A condition expression tree over named selections.
///
/// Sigma's `1 of them` / `all of sel*` quantifiers never appear here:
/// the parser resolves them against the actual selection names and
/// desugars into `Or`/`And` chains, so evaluation only ever sees these
/// four shapes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConditionExpr {
    /// Leaf: "does the selection with this name match the event?"
    Selection(String),
    Not(Box<ConditionExpr>),
    And(Box<ConditionExpr>, Box<ConditionExpr>),
    Or(Box<ConditionExpr>, Box<ConditionExpr>),
}

impl ConditionExpr {
    /// Every selection name this expression references.
    fn referenced_names(&self, out: &mut Vec<String>) {
        match self {
            ConditionExpr::Selection(name) => out.push(name.clone()),
            ConditionExpr::Not(inner) => inner.referenced_names(out),
            ConditionExpr::And(a, b) | ConditionExpr::Or(a, b) => {
                a.referenced_names(out);
                b.referenced_names(out);
            }
        }
    }

    /// Left-folds expressions into a chain with the given combinator.
    /// Used by the parser to desugar `1 of` (Or) and `all of` (And).
    /// Returns `None` for an empty list — the caller decides what an
    /// empty quantifier set means (the parser rejects it).
    pub(crate) fn fold(
        exprs: impl IntoIterator<Item = ConditionExpr>,
        combine: fn(Box<ConditionExpr>, Box<ConditionExpr>) -> ConditionExpr,
    ) -> Option<ConditionExpr> {
        let mut iter = exprs.into_iter();
        let first = iter.next()?;
        Some(iter.fold(first, |acc, next| combine(Box::new(acc), Box::new(next))))
    }
}

/// A rule: named selections plus a condition expression combining them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rule {
    selections: BTreeMap<String, Selection>,
    condition: ConditionExpr,
}

impl Rule {
    /// Builds a rule, verifying that every selection name the condition
    /// references actually exists — so the matcher can never be asked
    /// about a ghost selection.
    pub fn new(
        selections: BTreeMap<String, Selection>,
        condition: ConditionExpr,
    ) -> Result<Self, ConditionError> {
        let mut names = Vec::new();
        condition.referenced_names(&mut names);
        for name in names {
            if !selections.contains_key(&name) {
                return Err(ConditionError::UnknownSelection { name });
            }
        }
        Ok(Self { selections, condition })
    }

    /// A rule with one anonymous selection and the trivial condition —
    /// the session-1 shape. Infallible by construction.
    pub fn single(selection: Selection) -> Self {
        let name = "selection".to_owned();
        Self {
            selections: BTreeMap::from([(name.clone(), selection)]),
            condition: ConditionExpr::Selection(name),
        }
    }

    pub fn selections(&self) -> &BTreeMap<String, Selection> {
        &self.selections
    }

    pub fn selection(&self, name: &str) -> Option<&Selection> {
        self.selections.get(name)
    }

    pub fn condition(&self) -> &ConditionExpr {
        &self.condition
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn substring_ops_reject_int_values() {
        for op in [MatchOp::Contains, MatchOp::StartsWith, MatchOp::EndsWith] {
            let err = FieldMatch::new("EventID", op, 4688i64)
                .expect_err("int operand should be rejected");
            assert_eq!(
                err,
                ConditionError::InvalidOperand {
                    field: "EventID".into(),
                    op,
                }
            );
        }
    }

    #[test]
    fn substring_ops_reject_int_anywhere_in_a_list() {
        let err = FieldMatch::new_any(
            "CommandLine",
            MatchOp::Contains,
            vec![FieldValue::from("-enc"), FieldValue::from(4688i64)],
        )
        .expect_err("list containing an int should be rejected");
        assert!(matches!(err, ConditionError::InvalidOperand { .. }));
    }

    #[test]
    fn empty_value_list_is_rejected() {
        let err = FieldMatch::new_any("Image", MatchOp::Equals, vec![])
            .expect_err("empty candidate list should be rejected");
        assert_eq!(err, ConditionError::EmptyValues { field: "Image".into() });
    }

    #[test]
    fn equals_accepts_both_value_types() {
        assert!(FieldMatch::new("EventID", MatchOp::Equals, 4688i64).is_ok());
        assert!(FieldMatch::new("Image", MatchOp::Equals, "cmd.exe").is_ok());
    }

    #[test]
    fn rule_rejects_condition_over_missing_selection() {
        let selections = BTreeMap::from([("selection".to_owned(), Selection::default())]);
        let condition = ConditionExpr::And(
            Box::new(ConditionExpr::Selection("selection".into())),
            Box::new(ConditionExpr::Not(Box::new(ConditionExpr::Selection(
                "ghost".into(),
            )))),
        );
        let err = Rule::new(selections, condition).expect_err("ghost name should be rejected");
        assert_eq!(err, ConditionError::UnknownSelection { name: "ghost".into() });
    }
}
