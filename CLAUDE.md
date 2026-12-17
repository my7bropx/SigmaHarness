# sigma-harness

A Sigma detection test harness in Rust, part of blue-team-kit. It generates synthetic
log events that should and shouldn't match a Sigma rule, then confirms the rule's
matcher behaves correctly. Schema-agnostic core: the matcher and generator work off
whatever fields a rule names, not a hardcoded log schema.

## Conventions (enforce strictly)
- No unwrap/expect/panic in library code. expect only inside #[cfg(test)].
- Per-module error enum built on thiserror. Crate-level Error aggregates them via #[from].
- #![forbid(unsafe_code)] stays.
- Edition 2021. Validate at construction so downstream code can't receive garbage.
- Every session ends green: cargo test AND cargo clippy --all-targets -- -D warnings.

## Environment
- Editor is Neovim. Do NOT create .vscode/, launch.json, tasks.json, or any IDE config.
- serde_yaml is fine despite upstream deprecation. Don't rabbit-hole the serde_yaml vs
  serde_yml choice — pick one, move on.

## Layout
- event.rs   — LogEvent (field->FieldValue map), FieldValue {Str, Int}.
- condition.rs — MatchOp -> FieldMatch (holds Vec of candidate values, OR within a field)
  -> Selection (AND) -> Rule (BTreeMap of named Selections + ConditionExpr tree:
  Selection leaf / Not / And / Or). Validated at construction (ConditionError);
  Rule::new rejects conditions referencing missing selections. Rule::single for the
  one-anonymous-selection shape.
- matcher.rs — matches(rule, event) -> bool evaluates the ConditionExpr tree; a leaf is
  "does that named selection match". Case-insensitive strings; missing field or
  type mismatch = no match, not an error. (Documented at top of module.)
- parse.rs   — Sigma YAML -> Rule. ParseError. Condition pipeline: tokenizer ->
  recursive descent (not > and > or, parens) -> `1 of`/`all of` over them/wildcards
  desugared to Or/And chains at parse time (quantifiers never reach the tree).
- generate.rs — generate(rule) -> GeneratedCases { positive, near_misses (labeled
  selection+field) }. Plan walk (satisfy/avoid sets; Or picks left branch, falls back
  right; `not` only over a leaf, else UnsupportedForNegation). EVERY emitted event is
  self-verified through matches(); on doubt -> GenerationError, never a guess.
  Near-misses only for positive-side fields; filter-breaking is a later session.
- runner.rs  — run_path(file-or-dir) -> Summary of four-way Outcomes {Pass, Fail, Skip,
  Error}. NEVER collapse these: Fail = wrong verdict / SelfVerification (detection-
  quality alarm); Skip = generator declined (tooling gap, reason carried); Error =
  parse/IO (reason carried). Runner re-verifies emitted cases independently.
  Summary::should_fail(strict) is the exit-code contract.
- main.rs    — thin CLI binary: sigma-harness <PATH> [--json] [--strict]. Style matches
  sibling validate-rs (colour palette, [TAG] lines, Result: summary, NO_COLOR/TERM).
  Default exit red only on Fail; --strict also reds Skip/Error. No logic in main.
- error.rs   — crate-level Error.

## Status
- [x] Session 1: matching core
- [x] Session 2a: YAML parsing, single-selection only (boundary since removed by 2b;
      ParseError::UnsupportedCondition no longer exists).
- [x] Session 2b: condition grammar — named selections + and/or/not/"1 of"/"all of",
      parens, `them`, prefix wildcards. Real tokenizer + recursive-descent parser in
      parse.rs. Counted quantifiers (`2 of them`) are NOT supported (UnknownToken).
- [x] Session 3: event generator — generate.rs. One verified positive + one verified
      near-miss per positive-side required field. Known limits: no near-misses for
      filter (`not`) selections; `not` over complex exprs unsupported; counted
      quantifier positives inherit 2b's `1`/`all`-only grammar.
- [x] Session 4: runner + CLI — runner.rs + src/main.rs. Four-way outcome per rule,
      CI exit-code contract (default: red only on FAIL; --strict reds SKIP/ERROR too),
      --json array output. Real packs: 34 pass / 3 error (|re, |contains|all parse
      limits) / exit 0.

ROADMAP COMPLETE. Natural follow-ons, none started: |contains|all (AND-within-field),
|re (regex dep), counted quantifiers (`2 of`), filter-breaking near-misses (negative-
side generation).

## Test rules
Real rules under integration test (tests/real_rule.rs), all under
blue-team-kit/bluelab/detections/sigma-starter-pack/rules/:
- execution/win_office_spawning_shell.yml (single selection, list values)
- defense_evasion/win_security_log_cleared.yml (selection OR selection)
- credential_access/win_lsass_access_credential_dumping.yml (selection and not filter)
tests/end_to_end.rs sweeps ALL 37 rules in both packs (starter + linux-auditd)
through parse -> generate -> independent matcher re-verification. Every rule must
fully round-trip or hit a whitelisted known limit (|re, |contains|all). Coverage
floor pinned at 34 round-trips — regressions fail the sweep.
Assumes a sibling blue-team-kit checkout for integration tests.

## Scope discipline
Keep sessions tight. Do NOT "while we're here" into future sessions' scope. If a task
pulls toward the next milestone, stop and flag it.
