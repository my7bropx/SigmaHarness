//! Parsing Sigma YAML into the condition model.
//!
//! The detection block holds any number of named selections (maps of
//! `Field|modifier: value`) plus a `condition` string combining them.
//! The condition goes through a real pipeline: [`tokenize`] turns the
//! string into tokens, a recursive-descent parser builds a
//! [`ConditionExpr`] tree honoring Sigma precedence (`not` binds
//! tightest, then `and`, then `or`; parentheses group), and the
//! `1 of ...` / `all of ...` quantifiers are resolved against the actual
//! selection names right here and desugared into `Or`/`And` chains — so
//! the tree the matcher evaluates only ever contains leaves, `not`,
//! `and`, and `or`.

use std::collections::BTreeMap;
use std::path::Path;

use serde::Deserialize;
use thiserror::Error;

use crate::condition::{ConditionError, ConditionExpr, FieldMatch, MatchOp, Rule, Selection};
use crate::event::FieldValue;

/// Errors produced while parsing a Sigma YAML rule.
#[derive(Debug, Error)]
pub enum ParseError {
    #[error("failed to read rule file")]
    Io(#[from] std::io::Error),

    #[error("invalid YAML")]
    Yaml(#[from] serde_yaml::Error),

    /// The parsed rule failed condition-model validation (e.g. a
    /// substring op on an integer, an empty value list, or a condition
    /// referencing a selection name that doesn't exist).
    #[error(transparent)]
    Condition(#[from] ConditionError),

    #[error("rule has no detection block")]
    MissingDetection,

    #[error("detection block has no condition")]
    MissingCondition,

    #[error("invalid detection block: {0}")]
    InvalidDetection(String),

    #[error("unknown token {token} in condition (supported: selection names, and/or/not, `1 of`/`all of`, `them`, parentheses, trailing `*` wildcards)")]
    UnknownToken { token: String },

    #[error("unexpected {token} in condition")]
    UnexpectedToken { token: String },

    #[error("condition ended unexpectedly (dangling operator?)")]
    UnexpectedEnd,

    #[error("quantifier over `{pattern}` matches no selection")]
    EmptyQuantifier { pattern: String },

    #[error("unknown modifier `{modifier}` on field `{field}`")]
    UnknownModifier { field: String, modifier: String },

    #[error("unsupported value for field `{field}`: {reason}")]
    UnsupportedValue { field: String, reason: String },

    #[error("selection `{name}` is not a map of field: value entries")]
    InvalidSelection { name: String },
}

/// The pieces of a Sigma rule this harness cares about. Everything else
/// (title, logsource, tags, ...) is ignored for now.
#[derive(Debug, Deserialize)]
struct RawRule {
    detection: Option<serde_yaml::Mapping>,
}

/// Parses a Sigma rule from YAML text.
pub fn parse_rule_str(yaml: &str) -> Result<Rule, ParseError> {
    let raw: RawRule = serde_yaml::from_str(yaml)?;
    let detection = raw.detection.ok_or(ParseError::MissingDetection)?;
    build_rule(&detection)
}

/// Reads and parses a Sigma rule file.
pub fn parse_rule_file(path: impl AsRef<Path>) -> Result<Rule, ParseError> {
    let yaml = std::fs::read_to_string(path)?;
    parse_rule_str(&yaml)
}

fn build_rule(detection: &serde_yaml::Mapping) -> Result<Rule, ParseError> {
    let mut condition: Option<String> = None;
    let mut selections: BTreeMap<String, Selection> = BTreeMap::new();

    for (key, value) in detection {
        let Some(key) = key.as_str() else {
            return Err(ParseError::InvalidDetection(
                "detection block has a non-string key".into(),
            ));
        };
        if key == "condition" {
            let Some(cond) = value.as_str() else {
                return Err(ParseError::InvalidDetection(
                    "condition is not a string".into(),
                ));
            };
            condition = Some(cond.to_owned());
        } else {
            selections.insert(key.to_owned(), parse_selection(key, value)?);
        }
    }

    let condition = condition.ok_or(ParseError::MissingCondition)?;
    let names: Vec<String> = selections.keys().cloned().collect();
    let expr = parse_condition(&condition, &names)?;

    // Rule::new re-checks that every leaf names a real selection; an
    // unknown name surfaces as ConditionError::UnknownSelection via #[from].
    Ok(Rule::new(selections, expr)?)
}

// ---------------------------------------------------------------------
// Condition tokenizer
// ---------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
enum Token {
    /// A selection name.
    Ident(String),
    /// A wildcard reference: the prefix before a trailing `*`.
    Pattern(String),
    And,
    Or,
    Not,
    Of,
    All,
    Them,
    One,
    LParen,
    RParen,
}

impl Token {
    fn describe(&self) -> String {
        match self {
            Token::Ident(name) => format!("`{name}`"),
            Token::Pattern(prefix) => format!("`{prefix}*`"),
            Token::And => "`and`".into(),
            Token::Or => "`or`".into(),
            Token::Not => "`not`".into(),
            Token::Of => "`of`".into(),
            Token::All => "`all`".into(),
            Token::Them => "`them`".into(),
            Token::One => "`1`".into(),
            Token::LParen => "`(`".into(),
            Token::RParen => "`)`".into(),
        }
    }
}

fn is_word_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || c == '_'
}

fn tokenize(input: &str) -> Result<Vec<Token>, ParseError> {
    let mut tokens = Vec::new();
    let mut chars = input.chars().peekable();

    while let Some(&c) = chars.peek() {
        if c.is_whitespace() {
            chars.next();
        } else if c == '(' {
            chars.next();
            tokens.push(Token::LParen);
        } else if c == ')' {
            chars.next();
            tokens.push(Token::RParen);
        } else if is_word_char(c) {
            let mut word = String::new();
            while let Some(&c) = chars.peek() {
                if !is_word_char(c) {
                    break;
                }
                word.push(c);
                chars.next();
            }
            if chars.peek() == Some(&'*') {
                chars.next();
                // `sel*ection` — a wildcard must end the word.
                if chars.peek().is_some_and(|&c| is_word_char(c)) {
                    return Err(ParseError::UnknownToken {
                        token: format!("`{word}*...`"),
                    });
                }
                tokens.push(Token::Pattern(word));
            } else {
                tokens.push(classify_word(word)?);
            }
        } else {
            return Err(ParseError::UnknownToken {
                token: format!("`{c}`"),
            });
        }
    }
    Ok(tokens)
}

fn classify_word(word: String) -> Result<Token, ParseError> {
    Ok(match word.as_str() {
        "and" => Token::And,
        "or" => Token::Or,
        "not" => Token::Not,
        "of" => Token::Of,
        "all" => Token::All,
        "them" => Token::Them,
        "1" => Token::One,
        // Counted quantifiers other than 1 (`2 of them`) aren't supported.
        w if w.chars().all(|c| c.is_ascii_digit()) => {
            return Err(ParseError::UnknownToken {
                token: format!("`{word}`"),
            })
        }
        _ => Token::Ident(word),
    })
}

// ---------------------------------------------------------------------
// Condition parser (recursive descent)
//
// expr       := and_expr ( "or" and_expr )*        -- or binds loosest
// and_expr   := not_expr ( "and" not_expr )*
// not_expr   := "not" not_expr | primary           -- not binds tightest
// primary    := "(" expr ")" | quantified | Ident
// quantified := ("1" | "all") "of" ("them" | Pattern | Ident)
// ---------------------------------------------------------------------

/// Parses a condition string into an expression tree, resolving
/// `of`-quantifiers against `names` (the rule's selection names, sorted).
/// Leaf-name existence is *not* checked here — that's the condition
/// model's invariant, enforced by `Rule::new`.
pub(crate) fn parse_condition(
    condition: &str,
    names: &[String],
) -> Result<ConditionExpr, ParseError> {
    let tokens = tokenize(condition)?;
    let mut parser = Parser { tokens, pos: 0, names };
    let expr = parser.parse_expr()?;
    match parser.peek() {
        // Trailing garbage after a complete expression, e.g. `a b`.
        Some(extra) => Err(ParseError::UnexpectedToken {
            token: extra.describe(),
        }),
        None => Ok(expr),
    }
}

struct Parser<'a> {
    tokens: Vec<Token>,
    pos: usize,
    names: &'a [String],
}

/// Which fold an `of`-quantifier desugars to.
#[derive(Clone, Copy)]
enum Quantifier {
    /// `1 of` = OR across the set.
    AnyOf,
    /// `all of` = AND across the set.
    AllOf,
}

impl Parser<'_> {
    fn peek(&self) -> Option<&Token> {
        self.tokens.get(self.pos)
    }

    fn advance(&mut self) -> Option<Token> {
        let token = self.tokens.get(self.pos).cloned();
        if token.is_some() {
            self.pos += 1;
        }
        token
    }

    /// Consumes the next token if it equals `expected`.
    fn eat(&mut self, expected: &Token) -> bool {
        if self.peek() == Some(expected) {
            self.pos += 1;
            true
        } else {
            false
        }
    }

    fn parse_expr(&mut self) -> Result<ConditionExpr, ParseError> {
        let mut left = self.parse_and()?;
        while self.eat(&Token::Or) {
            let right = self.parse_and()?;
            left = ConditionExpr::Or(Box::new(left), Box::new(right));
        }
        Ok(left)
    }

    fn parse_and(&mut self) -> Result<ConditionExpr, ParseError> {
        let mut left = self.parse_not()?;
        while self.eat(&Token::And) {
            let right = self.parse_not()?;
            left = ConditionExpr::And(Box::new(left), Box::new(right));
        }
        Ok(left)
    }

    fn parse_not(&mut self) -> Result<ConditionExpr, ParseError> {
        if self.eat(&Token::Not) {
            let inner = self.parse_not()?;
            Ok(ConditionExpr::Not(Box::new(inner)))
        } else {
            self.parse_primary()
        }
    }

    fn parse_primary(&mut self) -> Result<ConditionExpr, ParseError> {
        match self.advance() {
            Some(Token::LParen) => {
                let expr = self.parse_expr()?;
                if self.eat(&Token::RParen) {
                    Ok(expr)
                } else {
                    match self.peek() {
                        Some(token) => Err(ParseError::UnexpectedToken {
                            token: token.describe(),
                        }),
                        None => Err(ParseError::UnexpectedEnd),
                    }
                }
            }
            Some(Token::One) => self.parse_quantified(Quantifier::AnyOf),
            Some(Token::All) => self.parse_quantified(Quantifier::AllOf),
            Some(Token::Ident(name)) => Ok(ConditionExpr::Selection(name)),
            Some(other) => Err(ParseError::UnexpectedToken {
                token: other.describe(),
            }),
            None => Err(ParseError::UnexpectedEnd),
        }
    }

    fn parse_quantified(&mut self, quantifier: Quantifier) -> Result<ConditionExpr, ParseError> {
        if !self.eat(&Token::Of) {
            return match self.peek() {
                Some(token) => Err(ParseError::UnexpectedToken {
                    token: token.describe(),
                }),
                None => Err(ParseError::UnexpectedEnd),
            };
        }

        let (set, pattern): (Vec<String>, String) = match self.advance() {
            Some(Token::Them) => (self.names.to_vec(), "them".into()),
            Some(Token::Pattern(prefix)) => (
                self.names
                    .iter()
                    .filter(|name| name.starts_with(&prefix))
                    .cloned()
                    .collect(),
                format!("{prefix}*"),
            ),
            // An exact name is a quantifier set of one.
            Some(Token::Ident(name)) => (vec![name.clone()], name),
            Some(other) => {
                return Err(ParseError::UnexpectedToken {
                    token: other.describe(),
                })
            }
            None => return Err(ParseError::UnexpectedEnd),
        };

        let leaves = set.into_iter().map(ConditionExpr::Selection);
        let folded = match quantifier {
            Quantifier::AnyOf => ConditionExpr::fold(leaves, ConditionExpr::Or),
            Quantifier::AllOf => ConditionExpr::fold(leaves, ConditionExpr::And),
        };
        folded.ok_or(ParseError::EmptyQuantifier { pattern })
    }
}

// ---------------------------------------------------------------------
// Selection parsing (unchanged from session 2a)
// ---------------------------------------------------------------------

fn parse_selection(name: &str, body: &serde_yaml::Value) -> Result<Selection, ParseError> {
    let Some(entries) = body.as_mapping() else {
        return Err(ParseError::InvalidSelection { name: name.to_owned() });
    };

    let mut matches = Vec::with_capacity(entries.len());
    for (key, value) in entries {
        let Some(key) = key.as_str() else {
            return Err(ParseError::InvalidSelection { name: name.to_owned() });
        };
        let (field, op) = parse_field_key(key)?;
        let values = parse_values(&field, value)?;
        matches.push(FieldMatch::new_any(field, op, values)?);
    }
    Ok(Selection::new(matches))
}

/// Splits a Sigma field key into field name and op. A bare key means
/// `Equals`; exactly one known modifier selects its op. Unknown modifiers
/// and modifier chains (`|contains|all`) are errors, never ignored.
fn parse_field_key(key: &str) -> Result<(String, MatchOp), ParseError> {
    let mut parts = key.split('|');
    // `split` always yields at least one item, even for an empty string.
    let field = parts.next().unwrap_or_default().to_owned();
    let modifiers: Vec<&str> = parts.collect();

    let op = match modifiers.as_slice() {
        [] => MatchOp::Equals,
        ["equals"] => MatchOp::Equals,
        ["contains"] => MatchOp::Contains,
        ["startswith"] => MatchOp::StartsWith,
        ["endswith"] => MatchOp::EndsWith,
        other => {
            return Err(ParseError::UnknownModifier {
                field,
                modifier: other.join("|"),
            })
        }
    };
    Ok((field, op))
}

/// A scalar becomes one candidate value; a YAML list becomes a candidate
/// list (Sigma's OR-within-a-field). Anything else is out of scope.
fn parse_values(field: &str, value: &serde_yaml::Value) -> Result<Vec<FieldValue>, ParseError> {
    match value {
        serde_yaml::Value::Sequence(items) => items
            .iter()
            .map(|item| parse_scalar(field, item))
            .collect(),
        scalar => Ok(vec![parse_scalar(field, scalar)?]),
    }
}

fn parse_scalar(field: &str, value: &serde_yaml::Value) -> Result<FieldValue, ParseError> {
    match value {
        serde_yaml::Value::String(s) => Ok(FieldValue::Str(s.clone())),
        serde_yaml::Value::Number(n) => match n.as_i64() {
            Some(i) => Ok(FieldValue::Int(i)),
            None => Err(ParseError::UnsupportedValue {
                field: field.to_owned(),
                reason: format!("non-integer number {n}"),
            }),
        },
        other => Err(ParseError::UnsupportedValue {
            field: field.to_owned(),
            reason: format!("expected string or integer, got {other:?}"),
        }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::event::LogEvent;
    use crate::matcher::matches;

    // -- condition parser: tree shape ---------------------------------

    fn leaf(name: &str) -> ConditionExpr {
        ConditionExpr::Selection(name.to_owned())
    }

    fn and(a: ConditionExpr, b: ConditionExpr) -> ConditionExpr {
        ConditionExpr::And(Box::new(a), Box::new(b))
    }

    fn or(a: ConditionExpr, b: ConditionExpr) -> ConditionExpr {
        ConditionExpr::Or(Box::new(a), Box::new(b))
    }

    fn not(a: ConditionExpr) -> ConditionExpr {
        ConditionExpr::Not(Box::new(a))
    }

    fn names(list: &[&str]) -> Vec<String> {
        list.iter().map(|s| (*s).to_owned()).collect()
    }

    #[test]
    fn or_binds_looser_than_and() {
        let expr = parse_condition("a or b and c", &names(&["a", "b", "c"]))
            .expect("should parse");
        assert_eq!(expr, or(leaf("a"), and(leaf("b"), leaf("c"))));
    }

    #[test]
    fn not_binds_tighter_than_and() {
        let expr = parse_condition("not a and b", &names(&["a", "b"])).expect("should parse");
        assert_eq!(expr, and(not(leaf("a")), leaf("b")));
    }

    #[test]
    fn parens_override_precedence() {
        let expr = parse_condition("(a or b) and c", &names(&["a", "b", "c"]))
            .expect("should parse");
        assert_eq!(expr, and(or(leaf("a"), leaf("b")), leaf("c")));
    }

    #[test]
    fn one_of_them_folds_to_or_chain() {
        let expr = parse_condition("1 of them", &names(&["a", "b", "c"])).expect("should parse");
        assert_eq!(expr, or(or(leaf("a"), leaf("b")), leaf("c")));
    }

    #[test]
    fn all_of_them_folds_to_and_chain() {
        let expr = parse_condition("all of them", &names(&["a", "b", "c"])).expect("should parse");
        assert_eq!(expr, and(and(leaf("a"), leaf("b")), leaf("c")));
    }

    #[test]
    fn wildcard_resolves_by_prefix() {
        let all = names(&["filter", "selection_a", "selection_b"]);
        let expr = parse_condition("1 of selection*", &all).expect("should parse");
        assert_eq!(expr, or(leaf("selection_a"), leaf("selection_b")));

        let expr = parse_condition("all of selection*", &all).expect("should parse");
        assert_eq!(expr, and(leaf("selection_a"), leaf("selection_b")));
    }

    // -- condition parser: errors --------------------------------------

    #[test]
    fn unknown_token_is_an_error() {
        for cond in ["selection && filter", "selection @ filter", "2 of them"] {
            let err = parse_condition(cond, &names(&["selection", "filter"]))
                .expect_err("should fail");
            assert!(
                matches!(err, ParseError::UnknownToken { .. }),
                "`{cond}` should be UnknownToken, got {err:?}"
            );
        }
    }

    #[test]
    fn dangling_operator_is_an_error() {
        for cond in ["selection and", "not", "selection or (filter"] {
            let err = parse_condition(cond, &names(&["selection", "filter"]))
                .expect_err("should fail");
            assert!(
                matches!(err, ParseError::UnexpectedEnd),
                "`{cond}` should be UnexpectedEnd, got {err:?}"
            );
        }
    }

    #[test]
    fn trailing_garbage_is_an_error() {
        let err = parse_condition("selection filter", &names(&["selection", "filter"]))
            .expect_err("should fail");
        assert!(matches!(err, ParseError::UnexpectedToken { .. }));
    }

    #[test]
    fn empty_wildcard_set_is_an_error() {
        let err = parse_condition("1 of susp_*", &names(&["selection", "filter"]))
            .expect_err("should fail");
        assert!(matches!(
            err,
            ParseError::EmptyQuantifier { ref pattern } if pattern == "susp_*"
        ));
    }

    #[test]
    fn condition_referencing_missing_selection_is_an_error() {
        let yaml = r#"
detection:
  selection:
    EventID: 1
  condition: other_selection
"#;
        let err = parse_rule_str(yaml).expect_err("missing name should fail");
        assert!(matches!(
            err,
            ParseError::Condition(ConditionError::UnknownSelection { ref name })
                if name == "other_selection"
        ));
    }

    // -- full-rule behavior ---------------------------------------------

    const SIMPLE_RULE: &str = r#"
title: Test rule
detection:
  selection:
    EventID: 4688
    CommandLine|contains: '-EncodedCommand'
  condition: selection
"#;

    #[test]
    fn parses_and_matches_a_simple_rule() {
        let rule = parse_rule_str(SIMPLE_RULE).expect("simple rule should parse");

        let hit = LogEvent::new()
            .with("EventID", 4688i64)
            .with("CommandLine", "powershell.exe -encodedcommand SQBFAFgA");
        assert!(matches(&rule, &hit));

        let miss = LogEvent::new()
            .with("EventID", 4688i64)
            .with("CommandLine", "powershell.exe -NoProfile");
        assert!(!matches(&rule, &miss));
    }

    #[test]
    fn list_valued_field_matches_any_listed_value() {
        let yaml = r#"
detection:
  selection:
    Image|endswith:
      - '\cmd.exe'
      - '\powershell.exe'
  condition: selection
"#;
        let rule = parse_rule_str(yaml).expect("list rule should parse");

        let hit = LogEvent::new().with("Image", r"C:\Windows\System32\cmd.exe");
        assert!(matches(&rule, &hit));

        let miss = LogEvent::new().with("Image", r"C:\Windows\explorer.exe");
        assert!(!matches(&rule, &miss));
    }

    #[test]
    fn selection_and_not_filter_excludes_filtered_events() {
        let yaml = r#"
detection:
  selection:
    TargetImage|endswith: '\lsass.exe'
  filter:
    SourceImage|endswith: '\MsMpEng.exe'
  condition: selection and not filter
"#;
        let rule = parse_rule_str(yaml).expect("exclusion rule should parse");

        let hit = LogEvent::new()
            .with("TargetImage", r"C:\Windows\System32\lsass.exe")
            .with("SourceImage", r"C:\Tools\mimikatz.exe");
        assert!(matches(&rule, &hit));

        let filtered = LogEvent::new()
            .with("TargetImage", r"C:\Windows\System32\lsass.exe")
            .with("SourceImage", r"C:\ProgramData\Microsoft\Windows Defender\MsMpEng.exe");
        assert!(!matches(&rule, &filtered));
    }

    const THREE_SELECTIONS: &str = r#"
detection:
  sel_a:
    EventID: 1
  sel_b:
    EventID: 2
  other:
    EventID: 3
  condition: CONDITION
"#;

    fn three_selection_rule(condition: &str) -> Rule {
        parse_rule_str(&THREE_SELECTIONS.replace("CONDITION", condition))
            .expect("rule should parse")
    }

    #[test]
    fn one_of_them_matches_any_selection() {
        let rule = three_selection_rule("1 of them");
        assert!(matches(&rule, &LogEvent::new().with("EventID", 2i64)));
        assert!(matches(&rule, &LogEvent::new().with("EventID", 3i64)));
        assert!(!matches(&rule, &LogEvent::new().with("EventID", 4i64)));
    }

    #[test]
    fn all_of_them_requires_every_selection() {
        // The three selections want EventID 1, 2, and 3 at once — a single
        // event can't satisfy all with one EventID value.
        let rule = three_selection_rule("all of them");
        assert!(!matches(&rule, &LogEvent::new().with("EventID", 1i64)));
    }

    #[test]
    fn wildcard_quantifiers_resolve_the_prefixed_set() {
        // `1 of sel_*` covers sel_a/sel_b but NOT `other`.
        let rule = three_selection_rule("1 of sel_*");
        assert!(matches(&rule, &LogEvent::new().with("EventID", 1i64)));
        assert!(matches(&rule, &LogEvent::new().with("EventID", 2i64)));
        assert!(!matches(&rule, &LogEvent::new().with("EventID", 3i64)));

        // `all of sel_*` needs sel_a AND sel_b — impossible on one EventID.
        let rule = three_selection_rule("all of sel_*");
        assert!(!matches(&rule, &LogEvent::new().with("EventID", 1i64)));
    }

    #[test]
    fn or_across_two_selections() {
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
        let rule = parse_rule_str(yaml).expect("or rule should parse");

        let security = LogEvent::new().with("Channel", "Security").with("EventID", 1102i64);
        let system = LogEvent::new().with("Channel", "System").with("EventID", 104i64);
        let unrelated = LogEvent::new().with("Channel", "Security").with("EventID", 4624i64);
        assert!(matches(&rule, &security));
        assert!(matches(&rule, &system));
        assert!(!matches(&rule, &unrelated));
    }

    // -- field/value parsing (unchanged behavior from 2a) ---------------

    #[test]
    fn unknown_modifier_is_a_parse_error() {
        let yaml = r#"
detection:
  selection:
    CommandLine|regex: '.*'
  condition: selection
"#;
        let err = parse_rule_str(yaml).expect_err("unknown modifier should fail");
        assert!(matches!(
            err,
            ParseError::UnknownModifier { ref field, ref modifier }
                if field == "CommandLine" && modifier == "regex"
        ));
    }

    #[test]
    fn modifier_chain_is_an_error() {
        let yaml = r#"
detection:
  selection:
    CommandLine|contains|all:
      - 'foo'
      - 'bar'
  condition: selection
"#;
        let err = parse_rule_str(yaml).expect_err("modifier chain should fail");
        assert!(matches!(
            err,
            ParseError::UnknownModifier { ref modifier, .. } if modifier == "contains|all"
        ));
    }

    #[test]
    fn missing_detection_and_condition_are_errors() {
        let err = parse_rule_str("title: no detection\n").expect_err("should fail");
        assert!(matches!(err, ParseError::MissingDetection));

        let err = parse_rule_str("detection:\n  selection:\n    EventID: 1\n")
            .expect_err("should fail");
        assert!(matches!(err, ParseError::MissingCondition));
    }

    #[test]
    fn empty_value_list_surfaces_as_condition_error() {
        let yaml = r#"
detection:
  selection:
    Image|endswith: []
  condition: selection
"#;
        let err = parse_rule_str(yaml).expect_err("empty list should fail");
        assert!(matches!(
            err,
            ParseError::Condition(ConditionError::EmptyValues { .. })
        ));
    }
}
