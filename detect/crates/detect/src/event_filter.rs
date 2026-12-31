//! Leaves out events in the query that no rule can use, because to read an event takes much longer than to skip it.

use std::iter::once;

use siem_contracts::FieldPath;
use siem_contracts::event_fields::UNMAPPED;
use siem_contracts::query::quoted;

use crate::condition::{Condition, Scalar, Test};
use crate::group_counter::Groups;
use crate::rule::Group;
use crate::{Earlier, Rule};

const EVERYTHING: &str = "true";
/// Each makes the query longer.
const MAX_GROUPS: usize = 200;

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

    /// Leaves out other groups too, unless there are very many to look for.
    pub(crate) fn for_groups(wanted: &[(&Rule, &Groups)]) -> Self {
        let filters = wanted.iter().map(|(rule, groups)| {
            let Self(of_rule) = Self::for_rules([*rule]);
            match &rule.after {
                Some(after) if groups.len() <= MAX_GROUPS => {
                    let of_groups = any(groups.keys().map(|group| could_be_in(after, group)));
                    format!("({of_rule} AND {of_groups})")
                }
                _ => of_rule,
            }
        });
        Self(any(filters))
    }

    /// What the detector asks for if it has to read the group of this event. None if the event is in no group.
    #[cfg(feature = "testing")]
    pub fn for_group_of(rule: &Rule, event: &siem_contracts::Event) -> Option<Self> {
        let group = rule.group_of(&crate::fields::Fields::of(event))?;
        let nowhere = siem_contracts::interfaces::KvKey {
            partition: String::new(),
            sort: String::new(),
        };
        Some(Self::for_groups(&[(rule, &[(group, nowhere)].into())]))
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

/// Any place can hold the first value of the group, because one with an empty object before it counts as nothing.
fn could_be_in(after: &Earlier, group: &Group) -> String {
    let fields = after.same.iter().zip(group);
    all(fields.map(|(places, values)| {
        let first = values.first().map(|value| serde_json::from_str(value));
        match first {
            Some(Ok(value)) => any(places.iter().map(|place| could_be(place, &value))),
            _ => EVERYTHING.to_owned(),
        }
    }))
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
