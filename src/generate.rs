//! The event generator: given a parsed [`Rule`], produce a synthetic
//! [`LogEvent`] that SHOULD match and near-miss events that SHOULDN'T.
//!
//! # Self-verification is mandatory
//!
//! Every event this module emits is fed back through the real
//! [`matches`](crate::matcher::matches) before it is returned: the
//! positive must match, every near-miss must not. If the generator
//! cannot construct a value it is confident about, it fails loudly with
//! a [`GenerationError`] — it never emits a guess. Generation and
//! matching therefore cannot disagree about any emitted case.
//!
//! # Known limitation: negated selections (filters)
//!
//! Near-misses are enumerated only for POSITIVE-side required fields —
//! the fields of selections the condition needs to be true. Fields
//! inside `not`-selections (filters) are skipped: "break a filter"
//! means making the event match *more*, the opposite mental model, and
//! belongs to a later session. The positive event still respects
//! filters correctly — it must match the whole rule, `not` included —
//! and `not` over anything more complex than a single selection name is
//! rejected with [`GenerationError::UnsupportedForNegation`].

use std::collections::{BTreeMap, BTreeSet};

use thiserror::Error;

use crate::condition::{ConditionExpr, FieldMatch, MatchOp, Rule, Selection};
use crate::event::{FieldValue, LogEvent};
use crate::matcher::{matches, selection_matches, value_matches};

/// Errors produced while generating synthetic events.
#[derive(Debug, Error)]
pub enum GenerationError {
    /// `not` over anything but a single selection name. Negating a
    /// complex expression needs the filter-breaking model (later session).
    #[error("cannot generate for `not` over a complex expression: {detail}")]
    UnsupportedForNegation { detail: String },

    /// No Or branch could be planned (or a branch requires a selection
    /// to be both satisfied and avoided, e.g. `a and not a`).
    #[error("no satisfiable branch in condition: {detail}")]
    NoSatisfiableBranch { detail: String },

    /// Two satisfied selections pin the same field and no constructed
    /// value satisfies every constraint at once.
    #[error("conflicting constraints on field `{field}`: no value satisfies all selections")]
    ConflictingConstraints { field: String },

    /// The built positive accidentally satisfies a negated selection
    /// (field overlap between a satisfied selection and a filter).
    #[error("generated positive accidentally satisfies negated selection `{name}`")]
    NegatedSelectionCollision { name: String },

    /// No breaking value could be constructed that provably fails the
    /// field AND flips the whole rule to no-match.
    #[error("could not construct a breaking value for field `{field}`")]
    CannotBreak { field: String },

    /// The final round-trip through the matcher disagreed. This is a
    /// generator bug surfacing loudly instead of a lying event.
    #[error("self-verification failed: {detail}")]
    SelfVerification { detail: String },
}

/// One synthetic near-miss: the positive event with exactly one field
/// broken, labeled with which selection/field it breaks.
#[derive(Debug, Clone)]
pub struct NearMiss {
    event: LogEvent,
    selection: String,
    field: String,
}

impl NearMiss {
    pub fn event(&self) -> &LogEvent {
        &self.event
    }

    /// Name of the selection whose field was broken.
    pub fn selection(&self) -> &str {
        &self.selection
    }

    /// The field that was broken.
    pub fn field(&self) -> &str {
        &self.field
    }

    /// Test-only: see [`GeneratedCases::from_parts`].
    #[cfg(test)]
    pub(crate) fn from_parts(event: LogEvent, selection: String, field: String) -> Self {
        Self { event, selection, field }
    }
}

/// Output of the generator: one verified positive event plus one
/// verified near-miss per positive-side required field.
#[derive(Debug, Clone)]
pub struct GeneratedCases {
    positive: LogEvent,
    near_misses: Vec<NearMiss>,
}

impl GeneratedCases {
    pub fn positive(&self) -> &LogEvent {
        &self.positive
    }

    pub fn near_misses(&self) -> &[NearMiss] {
        &self.near_misses
    }

    /// Test-only: assemble arbitrary (possibly lying) cases, so the
    /// runner's independent re-verification path can be exercised.
    #[cfg(test)]
    pub(crate) fn from_parts(positive: LogEvent, near_misses: Vec<NearMiss>) -> Self {
        Self { positive, near_misses }
    }
}

/// Generates a verified positive event and one verified near-miss per
/// required field. See the module docs for guarantees and limitations.
pub fn generate(rule: &Rule) -> Result<GeneratedCases, GenerationError> {
    let plan = plan_expr(rule.condition())?;
    let positive = build_positive(rule, &plan)?;
    let near_misses = build_near_misses(rule, &plan, &positive)?;
    Ok(GeneratedCases { positive, near_misses })
}

// ---------------------------------------------------------------------
// Phase 1: plan — which selections to satisfy, which to avoid
// ---------------------------------------------------------------------

#[derive(Debug, Default, Clone)]
struct Plan {
    satisfy: BTreeSet<String>,
    avoid: BTreeSet<String>,
}

impl Plan {
    fn merge(mut self, other: Plan) -> Result<Plan, GenerationError> {
        self.satisfy.extend(other.satisfy);
        self.avoid.extend(other.avoid);
        if let Some(clash) = self.satisfy.intersection(&self.avoid).next() {
            return Err(GenerationError::NoSatisfiableBranch {
                detail: format!("selection `{clash}` would need to match and not match at once"),
            });
        }
        Ok(self)
    }
}

fn plan_expr(expr: &ConditionExpr) -> Result<Plan, GenerationError> {
    match expr {
        ConditionExpr::Selection(name) => Ok(Plan {
            satisfy: BTreeSet::from([name.clone()]),
            avoid: BTreeSet::new(),
        }),
        ConditionExpr::And(a, b) => plan_expr(a)?.merge(plan_expr(b)?),
        // Prefer the left branch; fall back to the right if the left
        // can't be planned (e.g. contains an unsupported negation).
        ConditionExpr::Or(a, b) => plan_expr(a).or_else(|left_err| {
            plan_expr(b).map_err(|right_err| GenerationError::NoSatisfiableBranch {
                detail: format!("left branch: {left_err}; right branch: {right_err}"),
            })
        }),
        ConditionExpr::Not(inner) => match inner.as_ref() {
            ConditionExpr::Selection(name) => Ok(Plan {
                satisfy: BTreeSet::new(),
                avoid: BTreeSet::from([name.clone()]),
            }),
            other => Err(GenerationError::UnsupportedForNegation {
                detail: format!("{other:?}"),
            }),
        },
    }
}

// ---------------------------------------------------------------------
// Phase 2: build the positive event
// ---------------------------------------------------------------------

fn build_positive(rule: &Rule, plan: &Plan) -> Result<LogEvent, GenerationError> {
    // Union all field constraints across satisfied selections, so a
    // field pinned by two selections gets ONE value satisfying both.
    let mut constraints: BTreeMap<&str, Vec<&FieldMatch>> = BTreeMap::new();
    for name in &plan.satisfy {
        for fm in selection_by_name(rule, name)?.matches() {
            constraints.entry(fm.field()).or_default().push(fm);
        }
    }

    let mut event = LogEvent::new();
    for (field, fms) in &constraints {
        let value = satisfying_value_for_all(field, fms)?;
        event.insert(*field, value);
    }

    // Avoided selections must not be satisfied. Their fields are never
    // set on purpose, so this only trips on field overlap with a
    // satisfied selection — fail loudly rather than emit a maybe.
    for name in &plan.avoid {
        if selection_matches(selection_by_name(rule, name)?, &event) {
            return Err(GenerationError::NegatedSelectionCollision { name: name.clone() });
        }
    }

    // MANDATORY self-verification: the positive must match the full rule.
    if !matches(rule, &event) {
        return Err(GenerationError::SelfVerification {
            detail: format!(
                "constructed positive does not match the rule (satisfied: {:?})",
                plan.satisfy
            ),
        });
    }
    Ok(event)
}

/// Rule::new guarantees every condition leaf names a real selection, so
/// a miss here can only mean generator/plan corruption — surfaced as a
/// loud error, never a panic.
fn selection_by_name<'r>(rule: &'r Rule, name: &str) -> Result<&'r Selection, GenerationError> {
    rule.selection(name)
        .ok_or_else(|| GenerationError::SelfVerification {
            detail: format!("plan references unknown selection `{name}`"),
        })
}

/// Does this single value satisfy the field match (any of its candidates)?
fn fm_accepts(fm: &FieldMatch, value: &FieldValue) -> bool {
    fm.values()
        .iter()
        .any(|candidate| value_matches(fm.op(), candidate, value))
}

/// Constructs one value satisfying EVERY field match pinning a field:
/// each op/candidate pair proposes a value, and the first proposal that
/// all matches accept wins. If no single candidate works (two ANDed
/// selections pinning one field, e.g. `contains 'stop '` + `contains
/// 'sql'`), substring fragments are composed into one value.
fn satisfying_value_for_all(
    field: &str,
    fms: &[&FieldMatch],
) -> Result<FieldValue, GenerationError> {
    for fm in fms {
        for candidate in fm.values() {
            let Some(proposal) = satisfying_value(fm.op(), candidate) else {
                continue;
            };
            if fms.iter().all(|other| fm_accepts(other, &proposal)) {
                return Ok(proposal);
            }
        }
    }
    if let Some(composed) = composed_string_value(fms) {
        return Ok(composed);
    }
    Err(GenerationError::ConflictingConstraints {
        field: field.to_owned(),
    })
}

/// Composes one string satisfying several substring-style constraints at
/// once: startswith fragment(s) first, every contains fragment in the
/// middle, endswith fragment(s) last. Candidate combinations are walked
/// odometer-style (bounded), and every composition is verified against
/// all constraints before being accepted — an unverified guess is never
/// returned. `Equals` constraints can't be helped by composition (the
/// exact-value proposals were already tried), so their presence bails.
fn composed_string_value(fms: &[&FieldMatch]) -> Option<FieldValue> {
    const MAX_COMBINATIONS: usize = 128;

    if fms.len() < 2 || fms.iter().any(|fm| fm.op() == MatchOp::Equals) {
        return None;
    }

    // FieldMatch construction guarantees non-empty candidate lists.
    let lens: Vec<usize> = fms.iter().map(|fm| fm.values().len()).collect();
    let mut indices = vec![0usize; fms.len()];

    for _ in 0..MAX_COMBINATIONS {
        let mut front = String::new();
        let mut middle = String::new();
        let mut back = String::new();
        let mut composable = true;
        for (fm, &index) in fms.iter().zip(&indices) {
            let Some(FieldValue::Str(fragment)) = fm.values().get(index) else {
                composable = false; // Int fragment: substring ops can't hold
                break;
            };
            match fm.op() {
                MatchOp::StartsWith => front.push_str(fragment),
                MatchOp::Contains => middle.push_str(fragment),
                MatchOp::EndsWith => back.push_str(fragment),
                MatchOp::Equals => composable = false, // bailed above; belt and braces
            }
        }
        if composable {
            let proposal = FieldValue::Str(format!("{front}{middle}{back}"));
            if fms.iter().all(|fm| fm_accepts(fm, &proposal)) {
                return Some(proposal);
            }
        }

        // Advance the odometer to the next candidate combination.
        let mut position = 0;
        loop {
            let (Some(len), Some(slot)) = (lens.get(position), indices.get_mut(position))
            else {
                return None; // every combination exhausted
            };
            *slot += 1;
            if *slot < *len {
                break;
            }
            *slot = 0;
            position += 1;
        }
    }
    None
}

/// Invents a value satisfying one op/candidate pair. `None` only for
/// combinations the condition model already makes unrepresentable
/// (substring ops on ints).
fn satisfying_value(op: MatchOp, candidate: &FieldValue) -> Option<FieldValue> {
    match (op, candidate) {
        (MatchOp::Equals, value) => Some(value.clone()),
        (MatchOp::EndsWith, FieldValue::Str(s)) => {
            Some(FieldValue::Str(format!(r"C:\synthetic{s}")))
        }
        (MatchOp::StartsWith, FieldValue::Str(s)) => {
            Some(FieldValue::Str(format!("{s}synthetic")))
        }
        (MatchOp::Contains, FieldValue::Str(s)) => {
            Some(FieldValue::Str(format!("synthetic {s} synthetic")))
        }
        (_, FieldValue::Int(_)) => None,
    }
}

// ---------------------------------------------------------------------
// Phase 3: near-misses — break one required field each
// ---------------------------------------------------------------------

fn build_near_misses(
    rule: &Rule,
    plan: &Plan,
    positive: &LogEvent,
) -> Result<Vec<NearMiss>, GenerationError> {
    let mut near_misses = Vec::new();
    for name in &plan.satisfy {
        for fm in selection_by_name(rule, name)?.matches() {
            let event = break_field(rule, positive, fm)?;
            near_misses.push(NearMiss {
                event,
                selection: name.clone(),
                field: fm.field().to_owned(),
            });
        }
    }
    Ok(near_misses)
}

/// Clones the positive and overwrites one field with a value that (a)
/// provably fails that field match — none of its candidates hold — and
/// (b) flips the WHOLE rule to no-match. Both are verified; if no
/// strategy passes both checks, this fails loudly.
fn break_field(
    rule: &Rule,
    positive: &LogEvent,
    fm: &FieldMatch,
) -> Result<LogEvent, GenerationError> {
    for proposal in breaking_proposals(fm) {
        if fm_accepts(fm, &proposal) {
            continue; // doesn't even break the field
        }
        let mut event = positive.clone();
        event.insert(fm.field(), proposal);
        // MANDATORY self-verification: the near-miss must NOT match.
        if !matches(rule, &event) {
            return Ok(event);
        }
    }
    Err(GenerationError::CannotBreak {
        field: fm.field().to_owned(),
    })
}

/// Deterministic candidate breaking values, most realistic first.
///
/// For an all-int equals list, some integer outside a candidate set of
/// size N is always found within N+1 tries (pigeonhole), so int-only
/// fields can never hit `CannotBreak`. String proposals use unusual
/// alphabets to dodge accidental substring hits; every proposal is
/// verified before use, so a pathological rule (e.g. `contains "e"`)
/// yields CannotBreak, never a lying event.
fn breaking_proposals(fm: &FieldMatch) -> Vec<FieldValue> {
    let mut proposals = Vec::new();

    let int_candidates: BTreeSet<i64> = fm
        .values()
        .iter()
        .filter_map(|v| match v {
            FieldValue::Int(i) => Some(*i),
            FieldValue::Str(_) => None,
        })
        .collect();
    if !int_candidates.is_empty() {
        let ceiling = int_candidates.len() as i64;
        for i in 0..=ceiling {
            if !int_candidates.contains(&i) {
                proposals.push(FieldValue::Int(i));
                break;
            }
        }
    }

    proposals.extend(
        [
            r"C:\synthetic\benign.exe",
            "sigma-harness-near-miss",
            "XQZWVKJH",
            "00000000",
            "________",
        ]
        .into_iter()
        .map(|s| FieldValue::Str(s.to_owned())),
    );
    proposals
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::parse::parse_rule_str;

    fn generated(yaml: &str) -> GeneratedCases {
        let rule = parse_rule_str(yaml).expect("rule should parse");
        generate(&rule).expect("generation should succeed")
    }

    const SINGLE_SELECTION: &str = r#"
detection:
  selection:
    EventID: 4688
    CommandLine|contains: '-EncodedCommand'
    Image|endswith: '\powershell.exe'
  condition: selection
"#;

    #[test]
    fn single_selection_positive_matches_and_near_misses_break_one_field_each() {
        let rule = parse_rule_str(SINGLE_SELECTION).expect("rule should parse");
        let cases = generate(&rule).expect("generation should succeed");

        assert!(matches(&rule, cases.positive()), "positive must match");

        // One near-miss per required field, each labeled and non-matching.
        assert_eq!(cases.near_misses().len(), 3);
        let mut broken: Vec<&str> = cases.near_misses().iter().map(NearMiss::field).collect();
        broken.sort_unstable();
        assert_eq!(broken, ["CommandLine", "EventID", "Image"]);

        for nm in cases.near_misses() {
            assert!(
                !matches(&rule, nm.event()),
                "near-miss breaking `{}` must not match",
                nm.field()
            );
            // Exactly one field differs from the positive.
            for other in ["EventID", "CommandLine", "Image"] {
                if other != nm.field() {
                    assert_eq!(
                        nm.event().get(other),
                        cases.positive().get(other),
                        "near-miss for `{}` must leave `{other}` untouched",
                        nm.field()
                    );
                }
            }
            assert_ne!(nm.event().get(nm.field()), cases.positive().get(nm.field()));
        }
    }

    #[test]
    fn or_list_field_positive_hits_one_candidate_and_near_miss_hits_none() {
        let yaml = r#"
detection:
  selection:
    Image|endswith:
      - '\cmd.exe'
      - '\powershell.exe'
      - '\wscript.exe'
  condition: selection
"#;
        let rule = parse_rule_str(yaml).expect("rule should parse");
        let cases = generate(&rule).expect("generation should succeed");

        assert!(matches(&rule, cases.positive()));
        assert_eq!(cases.near_misses().len(), 1);
        // The near-miss must fail against every candidate, which the
        // matcher itself proves: the whole selection is one FieldMatch.
        assert!(!matches(&rule, cases.near_misses()[0].event()));
    }

    #[test]
    fn exclusion_rule_positive_avoids_filter_and_filter_fields_are_skipped() {
        let yaml = r#"
detection:
  selection:
    TargetImage|endswith: '\lsass.exe'
    GrantedAccess|contains: '0x1410'
  filter_known_good:
    SourceImage|endswith: '\MsMpEng.exe'
  condition: selection and not filter_known_good
"#;
        let rule = parse_rule_str(yaml).expect("rule should parse");
        let cases = generate(&rule).expect("generation should succeed");

        // Positive matches the FULL rule — filter included.
        assert!(matches(&rule, cases.positive()));

        // Near-misses only for the positive selection's fields; the
        // filter's SourceImage is documented-skipped this session.
        assert_eq!(cases.near_misses().len(), 2);
        for nm in cases.near_misses() {
            assert_eq!(nm.selection(), "selection");
            assert_ne!(nm.field(), "SourceImage");
        }
    }

    #[test]
    fn every_generated_case_round_trips_through_the_matcher() {
        for yaml in [
            SINGLE_SELECTION,
            r#"
detection:
  sel_a:
    EventID: 1
  sel_b:
    Channel: 'Security'
  condition: 1 of sel_*
"#,
            r#"
detection:
  sel_a:
    EventID: 1
  sel_b:
    Channel: 'Security'
  condition: all of them
"#,
            r#"
detection:
  selection:
    Image|startswith: 'C:\Users\'
  filter:
    User: 'backup_svc'
  condition: selection and not filter
"#,
        ] {
            let rule = parse_rule_str(yaml).expect("rule should parse");
            let cases = generate(&rule).expect("generation should succeed");
            assert!(
                matches(&rule, cases.positive()),
                "positive verdict must be MATCH for:\n{yaml}"
            );
            for nm in cases.near_misses() {
                assert!(
                    !matches(&rule, nm.event()),
                    "near-miss on `{}` verdict must be NO-MATCH for:\n{yaml}",
                    nm.field()
                );
            }
        }
    }

    #[test]
    fn or_condition_satisfies_one_branch_and_enumerates_only_its_fields() {
        let yaml = r#"
detection:
  selection_security:
    Channel: 'Security'
    EventID: 1102
  selection_other:
    Channel: 'System'
    EventID: 104
  condition: selection_security or selection_other
"#;
        let cases = generated(yaml);
        // Left branch chosen: near-misses come from selection_security only.
        assert_eq!(cases.near_misses().len(), 2);
        for nm in cases.near_misses() {
            assert_eq!(nm.selection(), "selection_security");
        }
    }

    #[test]
    fn anded_selections_pinning_one_field_get_a_composed_value() {
        // Shape of the real win_service_stop_pre_encryption rule that
        // exposed this: no single candidate satisfies both `contains`
        // constraints on CommandLine, but a composed value does.
        let yaml = r#"
detection:
  net_stop:
    Image|endswith:
      - '\net.exe'
      - '\sc.exe'
    CommandLine|contains:
      - 'stop '
      - ' /f '
  targets:
    CommandLine|contains:
      - 'sql'
      - 'veeam'
  condition: net_stop and targets
"#;
        let rule = parse_rule_str(yaml).expect("rule should parse");
        let cases = generate(&rule).expect("composed value should satisfy both selections");

        assert!(matches(&rule, cases.positive()));
        // Image + CommandLine (net_stop) + CommandLine (targets).
        assert_eq!(cases.near_misses().len(), 3);
        for nm in cases.near_misses() {
            assert!(!matches(&rule, nm.event()), "near-miss on `{}`", nm.field());
        }
    }

    #[test]
    fn startswith_and_endswith_compose_across_selections() {
        let yaml = r#"
detection:
  in_temp:
    TargetFilename|startswith: '/tmp/'
  service_file:
    TargetFilename|endswith: '.service'
  condition: all of them
"#;
        let rule = parse_rule_str(yaml).expect("rule should parse");
        let cases = generate(&rule).expect("prefix+suffix should compose");
        assert!(matches(&rule, cases.positive()));
        assert_eq!(cases.near_misses().len(), 2);
    }

    #[test]
    fn truly_conflicting_equals_constraints_still_fail_loudly() {
        let yaml = r#"
detection:
  sel_a:
    User: 'alice'
  sel_b:
    User: 'bob'
  condition: sel_a and sel_b
"#;
        let rule = parse_rule_str(yaml).expect("rule should parse");
        let err = generate(&rule).expect_err("User can't equal two strings at once");
        assert!(matches!(
            err,
            GenerationError::ConflictingConstraints { ref field } if field == "User"
        ));
    }

    #[test]
    fn not_over_complex_expression_is_unsupported() {
        let yaml = r#"
detection:
  sel_a:
    EventID: 1
  sel_b:
    EventID: 2
  condition: not (sel_a or sel_b)
"#;
        let rule = parse_rule_str(yaml).expect("rule should parse");
        let err = generate(&rule).expect_err("complex negation should fail loudly");
        assert!(matches!(err, GenerationError::UnsupportedForNegation { .. }));
    }

    #[test]
    fn contradictory_condition_fails_loudly() {
        let yaml = r#"
detection:
  selection:
    EventID: 1
  condition: selection and not selection
"#;
        let rule = parse_rule_str(yaml).expect("rule should parse");
        let err = generate(&rule).expect_err("a and not a is unsatisfiable");
        assert!(matches!(err, GenerationError::NoSatisfiableBranch { .. }));
    }

    #[test]
    fn or_falls_back_to_a_plannable_branch() {
        // Left branch is self-contradictory; generator must pick the right.
        let yaml = r#"
detection:
  sel_a:
    EventID: 1
  sel_b:
    EventID: 2
  condition: (sel_a and not sel_a) or sel_b
"#;
        let cases = generated(yaml);
        assert_eq!(cases.near_misses().len(), 1);
        assert_eq!(cases.near_misses()[0].selection(), "sel_b");
    }

    #[test]
    fn filter_field_overlap_collision_fails_loudly() {
        // The filter pins the SAME field the selection must satisfy, with
        // a broader value — any value containing 'powershell.exe' also
        // contains 'powershell', so the positive necessarily satisfies
        // the filter, and the generator must refuse to emit a maybe.
        let yaml = r#"
detection:
  selection:
    Image|contains: 'powershell.exe'
  filter:
    Image|contains: 'powershell'
  condition: selection and not filter
"#;
        let rule = parse_rule_str(yaml).expect("rule should parse");
        match generate(&rule) {
            Err(GenerationError::NegatedSelectionCollision { name }) => {
                assert_eq!(name, "filter");
            }
            other => panic!("expected NegatedSelectionCollision, got {other:?}"),
        }
    }
}
