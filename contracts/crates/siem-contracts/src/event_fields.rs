use serde_json::{Map, Value};

use crate::FieldPath;

/// How a path starts that leads into `unmapped`.
pub const UNMAPPED: &str = "unmapped.";

/// The texts, numbers and booleans at `field` of an event. A path looks into every item of a list on its
/// way, so there can be several. `ocsf` and `unmapped` are those of the event.
pub fn values_at<'a>(
    ocsf: &'a Value,
    unmapped: &'a Map<String, Value>,
    field: &FieldPath,
) -> Vec<&'a Value> {
    let mut found = everything_at(ocsf, unmapped, field);
    found.retain(|value| !value.is_object());
    found
}

/// Whether there is anything at `field`, even if it only has fields of its own. `null` is nothing.
pub fn has_something_at(ocsf: &Value, unmapped: &Map<String, Value>, field: &FieldPath) -> bool {
    !everything_at(ocsf, unmapped, field).is_empty()
}

/// Like [`values_at`], and also what has fields of its own, such as each item of a list of objects.
pub fn everything_at<'a>(
    ocsf: &'a Value,
    unmapped: &'a Map<String, Value>,
    field: &FieldPath,
) -> Vec<&'a Value> {
    let mut values = Vec::new();
    match field.strip_prefix(UNMAPPED) {
        Some(path) => {
            if let Some((first, rest)) = split_first(path)
                && let Some(value) = unmapped.get(first)
            {
                collect(value, rest, &mut values);
            }
        }
        None => collect(ocsf, Some(field), &mut values),
    }
    values
}

fn split_first(path: &str) -> Option<(&str, Option<&str>)> {
    match path.split_once('.') {
        Some((first, rest)) => Some((first, Some(rest))),
        None => (!path.is_empty()).then_some((path, None)),
    }
}

fn collect<'a>(value: &'a Value, path: Option<&str>, values: &mut Vec<&'a Value>) {
    if let Value::Array(items) = value {
        for item in items {
            collect(item, path, values);
        }
        return;
    }
    match path.and_then(split_first) {
        Some((first, rest)) => {
            if let Some(next) = value.get(first) {
                collect(next, rest, values);
            }
        }
        None if value.is_null() => {}
        None => values.push(value),
    }
}
