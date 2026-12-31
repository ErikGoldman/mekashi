//! Leaves out events in the query that no rule can use, because to read an event takes much longer than to skip it.

use std::iter::once;

use siem_contracts::FieldPath;
use siem_contracts::event_fields::UNMAPPED;
use siem_contracts::query::quoted;

use crate::Rule;
use crate::condition::{Condition, Scalar, Test};

const EVERYTHING: &str = "true";

/// Lets through every event that has a role in one of its rules, and some others. A missed event could be a missed attack,
/// so whatever is hard to say in SQL lets everything through, and the rules look at each event again.
#[derive(Clone, Debug)]
pub struct EventFilter(String);

impl EventFilter {
    pub fn everything() -> Self {
        Self(EVERYTHING.to_owned())
    }

    pub fn for_rules<'a>(rules: impl IntoIterator<Item = &'a Rule>) -> Self {
        let conditions = rules.into_iter().flat_map(|rule| {
            let counts = rule.after.as_ref().map(|after| &after.counts);
            [Some(&rule.completes), counts]
        });
        Self(any(conditions.flatten().map(could_be_met)))
    }

    pub(crate) fn as_sql(&self) -> &str {
        &self.0
    }
}

fn could_be_met(condition: &Condition) -> String {
    match condition {
        Condition::All(parts) => all(parts.iter().map(could_be_met)),
        Condition::Any(parts) => any(parts.iter().map(could_be_met)),
        // An event that could meet the part can still fail to meet it.
        Condition::Not(_) => EVERYTHING.to_owned(),
        Condition::Fields(tests) => all(tests.iter().map(|(field, test)| match test {
            Test::Is(expected) => could_be(field, expected),
            Test::Like { .. } | Test::Exists { .. } => EVERYTHING.to_owned(),
        })),
    }
}

/// A list can be anywhere on the way to a value, and DuckDB finds nothing behind it. So only another value at the very
/// place shows that the event does not match.
fn could_be(field: &FieldPath, expected: &Scalar) -> String {
    let expected = match expected {
        Scalar::Text(text) => text.clone(),
        Scalar::Boolean(boolean) => boolean.to_string(),
        // The same number can be written in several ways if it is not a whole one.
        Scalar::Number(number) if number.is_f64() => return EVERYTHING.to_owned(),
        Scalar::Number(number) => number.to_string(),
    };
    let (column, path) = match field.strip_prefix(UNMAPPED) {
        Some(path) => ("unmapped", path),
        None => ("ocsf", field.as_str()),
    };
    let steps: String = path.split('.').map(|step| format!(".\"{step}\"")).collect();
    let place = format!("{column}, {}", quoted(&format!("${steps}")));
    format!(
        "coalesce(json_extract_string({place}) = {} OR json_type({place}) = 'ARRAY', true)",
        quoted(&expected)
    )
}

fn all(parts: impl Iterator<Item = String>) -> String {
    format!("({})", parts.collect::<Vec<_>>().join(" AND "))
}

/// Nothing, if there are no parts.
fn any(parts: impl Iterator<Item = String>) -> String {
    let parts = once("false".to_owned()).chain(parts);
    format!("({})", parts.collect::<Vec<_>>().join(" OR "))
}
