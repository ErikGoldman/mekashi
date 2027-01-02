use std::collections::BTreeSet;

use detect::fields_of;
use serde_json::Value;
use siem_contracts::Event;

const MAX_SAMPLES: usize = 8;
const MAX_SAMPLE_BYTES: usize = 6_000;

/// Recent events as rules see them. No two have the same fields, because the model needs to learn what there is, and not
/// how often.
pub(crate) fn different_events(events: &[Event]) -> Vec<String> {
    let mut known_shapes = BTreeSet::new();
    let different = events.iter().rev().filter_map(|event| {
        let fields = fields_of(event);
        let text = fields.to_string();
        let is_new = text.len() <= MAX_SAMPLE_BYTES && known_shapes.insert(shape_of(&fields));
        is_new.then_some(text)
    });
    different.take(MAX_SAMPLES).collect()
}

fn shape_of(fields: &Value) -> BTreeSet<String> {
    let mut shape = BTreeSet::new();
    add_paths(fields, String::new(), &mut shape);
    shape
}

fn add_paths(value: &Value, path: String, paths: &mut BTreeSet<String>) {
    match value {
        Value::Object(fields) => {
            for (name, inner) in fields {
                add_paths(inner, format!("{path}.{name}"), paths);
            }
        }
        _ => {
            paths.insert(path);
        }
    }
}
