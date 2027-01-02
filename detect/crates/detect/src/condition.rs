use std::collections::BTreeMap;

use serde::de::{Deserializer, Error};
use serde::{Deserialize, Serialize};
use serde_json::{Number, Value};
use siem_contracts::FieldPath;

use crate::fields::Values;
use crate::pattern::Pattern;

/// What has to be true of an event.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Condition {
    #[serde(deserialize_with = "not_empty")]
    All(Vec<Condition>),
    #[serde(deserialize_with = "not_empty")]
    Any(Vec<Condition>),
    Not(Box<Condition>),
    /// Every field passes its test.
    #[serde(deserialize_with = "not_empty")]
    Fields(BTreeMap<FieldPath, Test>),
    /// One item of a list passes all of a condition. Without this, each part could be true of another item.
    OneItem {
        of: FieldPath,
        is: Box<Condition>,
    },
}

/// For a field with several values, one of them is enough.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(untagged, deny_unknown_fields)]
pub enum Test {
    Is(Scalar),
    Like { like: Pattern },
    Exists { exists: bool },
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum Scalar {
    Boolean(bool),
    Number(Number),
    Text(String),
}

fn not_empty<'de, D, T>(deserializer: D) -> Result<T, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de>,
    for<'a> &'a T: IntoIterator,
{
    let parts = T::deserialize(deserializer)?;
    if (&parts).into_iter().next().is_none() {
        return Err(D::Error::custom(
            "a condition without parts would match every event",
        ));
    }
    Ok(parts)
}

impl Condition {
    pub(crate) fn field(field: FieldPath, test: Test) -> Self {
        Self::Fields(BTreeMap::from([(field, test)]))
    }

    pub(crate) fn is_met_by(&self, values: Values) -> bool {
        match self {
            Self::All(parts) => parts.iter().all(|part| part.is_met_by(values)),
            Self::Any(parts) => parts.iter().any(|part| part.is_met_by(values)),
            Self::Not(part) => !part.is_met_by(values),
            Self::Fields(tests) => tests
                .iter()
                .all(|(field, test)| test.is_passed_by(values, field)),
            Self::OneItem { of, is } => values.items_at(of).any(|item| is.is_met_by(item)),
        }
    }
}

impl Test {
    fn is_passed_by(&self, values: Values, field: &FieldPath) -> bool {
        let one_value = |passes: &dyn Fn(&Value) -> bool| values.at(field).into_iter().any(passes);
        match self {
            Self::Is(expected) => one_value(&|value| expected.is(value)),
            Self::Like { like } => one_value(&|value| like.matches(&as_text(value))),
            Self::Exists { exists } => values.has_something_at(field) == *exists,
        }
    }
}

impl Scalar {
    fn is(&self, value: &Value) -> bool {
        match (self, value) {
            (Self::Boolean(expected), Value::Bool(value)) => expected == value,
            (Self::Number(expected), Value::Number(value)) => expected == value,
            (Self::Text(expected), Value::String(value)) => expected == value,
            _ => false,
        }
    }
}

fn as_text(value: &Value) -> String {
    match value {
        Value::String(text) => text.clone(),
        other => other.to_string(),
    }
}
