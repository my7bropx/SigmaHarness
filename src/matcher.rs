//! The matching core: does an event satisfy a rule?
//!
//! # Why `matches` returns `bool` and not `Result`
//!
//! The only failure an op could hit at match time is a *type* mismatch:
//! the rule compares a string but the event carries an `Int` (or vice
//! versa). In a schema-agnostic log stream that is ordinary data, not a
//! programming error — Sigma semantics treat it exactly like an absent
//! field: the comparison simply does not match. Genuinely malformed
//! conditions (e.g. `Contains` with an integer value) are unrepresentable,
//! because [`FieldMatch::new`](crate::condition::FieldMatch::new) rejects
//! them at construction time. With both failure sources handled elsewhere,
//! matching itself is infallible.

use crate::condition::{ConditionExpr, FieldMatch, MatchOp, Rule, Selection};
use crate::event::{FieldValue, LogEvent};

/// Returns `true` if the rule's condition expression evaluates true
/// against the event. A leaf asks "does that named selection match?";
/// `and`/`or`/`not` fold over the answers.
///
/// String comparisons are case-insensitive, matching Sigma's default.
/// A field absent from the event never matches.
pub fn matches(rule: &Rule, event: &LogEvent) -> bool {
    eval(rule.condition(), rule, event)
}

fn eval(expr: &ConditionExpr, rule: &Rule, event: &LogEvent) -> bool {
    match expr {
        ConditionExpr::Selection(name) => rule
            .selection(name)
            // Unreachable: Rule::new validates every referenced name.
            // If it somehow happens, "no such selection" can't match.
            .is_some_and(|sel| selection_matches(sel, event)),
        ConditionExpr::Not(inner) => !eval(inner, rule, event),
        ConditionExpr::And(a, b) => eval(a, rule, event) && eval(b, rule, event),
        ConditionExpr::Or(a, b) => eval(a, rule, event) || eval(b, rule, event),
    }
}

/// A selection is a logical AND of its field matches. An empty selection
/// matches every event (vacuous AND). `pub(crate)` so the generator can
/// self-verify against the exact same semantics it targets.
pub(crate) fn selection_matches(selection: &Selection, event: &LogEvent) -> bool {
    selection.matches().iter().all(|fm| field_matches(fm, event))
}

fn field_matches(fm: &FieldMatch, event: &LogEvent) -> bool {
    let Some(actual) = event.get(fm.field()) else {
        return false;
    };

    // A list-valued field is Sigma's OR-within-a-field: any candidate wins.
    fm.values()
        .iter()
        .any(|candidate| value_matches(fm.op(), candidate, actual))
}

/// Whether one candidate value satisfies the op against an actual value.
/// `pub(crate)` for the generator (same reason as [`selection_matches`]).
pub(crate) fn value_matches(op: MatchOp, wanted: &FieldValue, actual: &FieldValue) -> bool {
    match (op, wanted, actual) {
        (MatchOp::Equals, FieldValue::Int(want), FieldValue::Int(got)) => want == got,
        (MatchOp::Equals, FieldValue::Str(want), FieldValue::Str(got)) => {
            fold(want) == fold(got)
        }
        (MatchOp::Contains, FieldValue::Str(want), FieldValue::Str(got)) => {
            fold(got).contains(&fold(want))
        }
        (MatchOp::StartsWith, FieldValue::Str(want), FieldValue::Str(got)) => {
            fold(got).starts_with(&fold(want))
        }
        (MatchOp::EndsWith, FieldValue::Str(want), FieldValue::Str(got)) => {
            fold(got).ends_with(&fold(want))
        }
        // Type mismatch between rule value and event value: not an error,
        // just not a match (see module docs).
        _ => false,
    }
}

/// Case-folds a string for Sigma's default case-insensitive comparison.
fn fold(s: &str) -> String {
    s.to_lowercase()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::condition::Selection;

    fn rule_of(matches: Vec<FieldMatch>) -> Rule {
        Rule::single(Selection::new(matches))
    }

    fn fm(field: &str, op: MatchOp, value: impl Into<FieldValue>) -> FieldMatch {
        FieldMatch::new(field, op, value).expect("valid field match in test")
    }

    #[test]
    fn equals_matches_exact_string() {
        let rule = rule_of(vec![fm("Image", MatchOp::Equals, r"C:\Windows\cmd.exe")]);
        let event = LogEvent::new().with("Image", r"C:\Windows\cmd.exe");
        assert!(matches(&rule, &event));
    }

    #[test]
    fn equals_rejects_different_string() {
        let rule = rule_of(vec![fm("Image", MatchOp::Equals, r"C:\Windows\cmd.exe")]);
        let event = LogEvent::new().with("Image", r"C:\Windows\powershell.exe");
        assert!(!matches(&rule, &event));
    }

    #[test]
    fn equals_is_case_insensitive() {
        let rule = rule_of(vec![fm("Image", MatchOp::Equals, r"c:\windows\CMD.EXE")]);
        let event = LogEvent::new().with("Image", r"C:\Windows\cmd.exe");
        assert!(matches(&rule, &event));
    }

    #[test]
    fn equals_matches_int() {
        let rule = rule_of(vec![fm("EventID", MatchOp::Equals, 4688i64)]);
        let event = LogEvent::new().with("EventID", 4688i64);
        assert!(matches(&rule, &event));
    }

    #[test]
    fn equals_rejects_different_int() {
        let rule = rule_of(vec![fm("EventID", MatchOp::Equals, 4688i64)]);
        let event = LogEvent::new().with("EventID", 4624i64);
        assert!(!matches(&rule, &event));
    }

    #[test]
    fn type_mismatch_is_not_a_match() {
        // Rule expects the string "4688", event carries the integer 4688.
        let rule = rule_of(vec![fm("EventID", MatchOp::Equals, "4688")]);
        let event = LogEvent::new().with("EventID", 4688i64);
        assert!(!matches(&rule, &event));

        // And the reverse direction.
        let rule = rule_of(vec![fm("EventID", MatchOp::Equals, 4688i64)]);
        let event = LogEvent::new().with("EventID", "4688");
        assert!(!matches(&rule, &event));
    }

    #[test]
    fn contains_matches_substring_case_insensitively() {
        let rule = rule_of(vec![fm("CommandLine", MatchOp::Contains, "-ENCODEDCOMMAND")]);
        let event =
            LogEvent::new().with("CommandLine", "powershell.exe -EncodedCommand SQBFAFgA");
        assert!(matches(&rule, &event));
    }

    #[test]
    fn contains_rejects_absent_substring() {
        let rule = rule_of(vec![fm("CommandLine", MatchOp::Contains, "-EncodedCommand")]);
        let event = LogEvent::new().with("CommandLine", "powershell.exe -NoProfile");
        assert!(!matches(&rule, &event));
    }

    #[test]
    fn starts_with_behaves() {
        let rule = rule_of(vec![fm("Image", MatchOp::StartsWith, r"c:\windows\")]);
        let hit = LogEvent::new().with("Image", r"C:\Windows\System32\cmd.exe");
        let miss = LogEvent::new().with("Image", r"D:\Tools\cmd.exe");
        assert!(matches(&rule, &hit));
        assert!(!matches(&rule, &miss));
    }

    #[test]
    fn ends_with_behaves() {
        let rule = rule_of(vec![fm("Image", MatchOp::EndsWith, r"\CMD.exe")]);
        let hit = LogEvent::new().with("Image", r"C:\Windows\System32\cmd.exe");
        let miss = LogEvent::new().with("Image", r"C:\Windows\System32\cmdkey.exe");
        assert!(matches(&rule, &hit));
        assert!(!matches(&rule, &miss));
    }

    #[test]
    fn missing_field_never_matches() {
        let rule = rule_of(vec![fm("User", MatchOp::Equals, "SYSTEM")]);
        let event = LogEvent::new().with("Image", r"C:\Windows\cmd.exe");
        assert!(!matches(&rule, &event));
    }

    #[test]
    fn extra_unrelated_fields_do_not_prevent_a_match() {
        let rule = rule_of(vec![
            fm("EventID", MatchOp::Equals, 4688i64),
            fm("Image", MatchOp::EndsWith, r"\cmd.exe"),
        ]);
        let event = LogEvent::new()
            .with("EventID", 4688i64)
            .with("Image", r"C:\Windows\System32\cmd.exe")
            .with("User", "SYSTEM")
            .with("LogonId", 0x3e7i64)
            .with("ParentImage", r"C:\Windows\explorer.exe");
        assert!(matches(&rule, &event));
    }

    #[test]
    fn all_field_matches_must_hold() {
        let rule = rule_of(vec![
            fm("EventID", MatchOp::Equals, 4688i64),
            fm("Image", MatchOp::EndsWith, r"\cmd.exe"),
        ]);
        // First match holds, second does not: AND semantics reject.
        let event = LogEvent::new()
            .with("EventID", 4688i64)
            .with("Image", r"C:\Windows\explorer.exe");
        assert!(!matches(&rule, &event));
    }

    #[test]
    fn list_valued_field_matches_any_candidate() {
        let fm = FieldMatch::new_any(
            "Image",
            MatchOp::EndsWith,
            vec![
                FieldValue::from(r"\cmd.exe"),
                FieldValue::from(r"\powershell.exe"),
                FieldValue::from(r"\wscript.exe"),
            ],
        )
        .expect("valid field match in test");
        let rule = rule_of(vec![fm]);

        // Hits the *second* candidate: OR-within-a-field.
        let hit = LogEvent::new().with("Image", r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe");
        assert!(matches(&rule, &hit));

        // Hits none of them.
        let miss = LogEvent::new().with("Image", r"C:\Windows\explorer.exe");
        assert!(!matches(&rule, &miss));
    }

    #[test]
    fn empty_selection_matches_any_event() {
        let rule = rule_of(vec![]);
        assert!(matches(&rule, &LogEvent::new()));
        assert!(matches(&rule, &LogEvent::new().with("anything", "at all")));
    }

    #[test]
    fn condition_tree_folds_over_named_selections() {
        // selection and not filter — hand-built tree, no parser involved.
        let selections = std::collections::BTreeMap::from([
            (
                "selection".to_owned(),
                Selection::new(vec![fm("Image", MatchOp::EndsWith, r"\cmd.exe")]),
            ),
            (
                "filter".to_owned(),
                Selection::new(vec![fm("User", MatchOp::Equals, "backup_svc")]),
            ),
        ]);
        let condition = ConditionExpr::And(
            Box::new(ConditionExpr::Selection("selection".into())),
            Box::new(ConditionExpr::Not(Box::new(ConditionExpr::Selection(
                "filter".into(),
            )))),
        );
        let rule = Rule::new(selections, condition).expect("valid rule in test");

        let hit = LogEvent::new()
            .with("Image", r"C:\Windows\System32\cmd.exe")
            .with("User", "attacker");
        assert!(matches(&rule, &hit));

        let filtered = LogEvent::new()
            .with("Image", r"C:\Windows\System32\cmd.exe")
            .with("User", "backup_svc");
        assert!(!matches(&rule, &filtered));

        let no_hit = LogEvent::new().with("Image", r"C:\Windows\explorer.exe");
        assert!(!matches(&rule, &no_hit));
    }
}
