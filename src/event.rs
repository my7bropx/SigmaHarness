//! Schema-agnostic log events.
//!
//! A [`LogEvent`] is just a bag of named fields. It makes no assumptions
//! about which fields exist — that is the whole point: Sigma rules are
//! written against many different log sources, and the matcher treats an
//! absent field as "does not match", never as an error.

use std::collections::HashMap;

/// A single field value inside a log event.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FieldValue {
    Str(String),
    Int(i64),
}

impl From<&str> for FieldValue {
    fn from(s: &str) -> Self {
        FieldValue::Str(s.to_owned())
    }
}

impl From<String> for FieldValue {
    fn from(s: String) -> Self {
        FieldValue::Str(s)
    }
}

impl From<i64> for FieldValue {
    fn from(n: i64) -> Self {
        FieldValue::Int(n)
    }
}

/// A schema-agnostic log event: a map from field name to value.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LogEvent {
    fields: HashMap<String, FieldValue>,
}

impl LogEvent {
    /// Creates an empty event.
    pub fn new() -> Self {
        Self::default()
    }

    /// Inserts a field, replacing any previous value under the same name.
    /// Returns `self` so events can be built fluently in tests.
    pub fn with(mut self, name: impl Into<String>, value: impl Into<FieldValue>) -> Self {
        self.fields.insert(name.into(), value.into());
        self
    }

    /// Inserts a field in place.
    pub fn insert(&mut self, name: impl Into<String>, value: impl Into<FieldValue>) {
        self.fields.insert(name.into(), value.into());
    }

    /// Looks up a field by name. `None` means the event does not carry it.
    pub fn get(&self, field: &str) -> Option<&FieldValue> {
        self.fields.get(field)
    }
}
