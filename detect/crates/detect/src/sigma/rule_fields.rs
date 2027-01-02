use serde::Serialize;
use serde_json::{Map, Value};
use siem_contracts::SourceId;
use siem_contracts::event_fields::{everything_at, values_at};

use super::log_source::{LogSource, NamedValues};

/// A field as a person who writes a rule knows it.
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct RuleField {
    /// What a Sigma rule calls it. None if a rule cannot name it.
    pub name: Option<String>,
    /// Where it is in an event.
    pub place: String,
    /// None if no event that we know has it.
    pub example: Option<Value>,
}

/// All fields that Sigma rules have a name for, even if no event has them.
pub fn named_fields(source_id: &SourceId) -> Vec<RuleField> {
    let source = LogSource::of(source_id);
    let fields = source.into_iter().flat_map(|it| it.fields);
    let fields = fields.flat_map(|(name, places)| {
        places.into_iter().map(move |place| RuleField {
            name: Some(name.clone()),
            place: place.to_string(),
            example: None,
        })
    });
    fields.collect()
}

/// What an event has, with the names for a rule. `event` is in the form of [`crate::fields_of`].
pub fn fields_in(source_id: &SourceId, event: &Value) -> Vec<RuleField> {
    let source = LogSource::of(source_id);
    let mut found = Vec::new();
    add_leaves(event, String::new(), &mut |place, value| {
        let name = source.as_ref().and_then(|it| it.name_of(&place));
        found.push(RuleField {
            name,
            place,
            example: Some(value.clone()),
        });
    });
    for (list, named) in source.iter().flat_map(|it| &it.named_values) {
        let in_list = format!("{}.", named.list.as_str());
        found.retain(|it| !it.place.starts_with(&in_list));
        found.extend(named.values_in(list, event));
    }
    found
}

/// The items of a list have the same place.
fn add_leaves(value: &Value, place: String, add: &mut impl FnMut(String, &Value)) {
    match value {
        Value::Object(fields) => {
            for (name, inner) in fields {
                let dot = if place.is_empty() { "" } else { "." };
                add_leaves(inner, format!("{place}{dot}{name}"), add);
            }
        }
        Value::Array(items) => {
            for item in items {
                add_leaves(item, place.clone(), add);
            }
        }
        _ => add(place, value),
    }
}

impl NamedValues {
    fn values_in(&self, list: &str, event: &Value) -> Vec<RuleField> {
        let nothing = Map::new();
        let unmapped = event["unmapped"].as_object().unwrap_or(&nothing);
        let mut found = Vec::new();
        for item in everything_at(event, unmapped, &self.list) {
            let Some(name) = values_at(item, &nothing, &self.name).first().copied() else {
                continue;
            };
            let values = self
                .values
                .iter()
                .flat_map(|it| values_at(item, &nothing, it));
            found.extend(values.map(|value| RuleField {
                name: name.as_str().map(|name| format!("{list}.{name}")),
                place: self.list.to_string(),
                example: Some(value.clone()),
            }));
        }
        found
    }
}
