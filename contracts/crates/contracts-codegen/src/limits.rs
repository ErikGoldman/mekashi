//! typify silently ignores some schema limits, such as `maximum` and `minItems`. This module maps
//! the ones we use to checked types, and refuses any other limit that Rust would not enforce.

use serde_json::{Map, Value};

type Schema = Map<String, Value>;

/// Keywords that typify enforces, and keywords that only describe.
const HANDLED_BY_TYPIFY: [&str; 12] = [
    "$ref",
    "additionalProperties",
    "const",
    "contentEncoding",
    "description",
    "enum",
    "items",
    "minLength",
    "oneOf",
    "pattern",
    "properties",
    "required",
];

/// Returns the name and the Rust type of each definition that needs a checked type.
pub fn checked_types(bundle: &Value) -> Result<Vec<(String, String)>, String> {
    let definitions = bundle["$defs"]
        .as_object()
        .ok_or("the bundle has no $defs")?;
    let mut checked = Vec::new();
    for (name, definition) in definitions {
        let schema = definition
            .as_object()
            .ok_or_else(|| format!("{name} is not an object"))?;
        if let Some(checked_type) = checked_type(schema) {
            checked.push((name.clone(), checked_type));
        } else {
            refuse_ignored_limits(name, schema)?;
        }
    }
    Ok(checked)
}

fn checked_type(schema: &Schema) -> Option<String> {
    let has_only = |keywords: &[&str]| {
        schema
            .keys()
            .all(|key| key == "description" || keywords.contains(&key.as_str()))
    };
    match schema.get("type")?.as_str()? {
        "integer" if has_only(&["type", "minimum", "maximum"]) => {
            let minimum = schema.get("minimum")?.as_u64()?;
            let maximum = schema.get("maximum")?.as_u64()?;
            Some(format!("crate::checked::Bounded<{minimum}, {maximum}>"))
        }
        "array" if has_only(&["type", "minItems", "items"]) && schema.get("minItems")? == 1 => {
            let item = schema.get("items")?.as_object()?;
            let item_type = item.get("$ref")?.as_str()?.strip_prefix("#/$defs/")?;
            Some(format!("crate::checked::NonEmpty<crate::{item_type}>"))
        }
        _ => None,
    }
}

fn refuse_ignored_limits(path: &str, schema: &Schema) -> Result<(), String> {
    for (keyword, value) in schema {
        let handled = match keyword.as_str() {
            "type" | "title" => true,
            // typify picks an unsigned or a non-zero integer, and ignores any other minimum.
            "minimum" => *value == 0 || *value == 1,
            other => HANDLED_BY_TYPIFY.contains(&other),
        };
        if !handled {
            return Err(format!(
                "{path}: Rust would not enforce \"{keyword}\": {value}. Move the limit to its own \
                 definition, and add a checked type for it if there is none."
            ));
        }
    }
    for (name, child) in child_schemas(schema) {
        refuse_ignored_limits(&format!("{path}.{name}"), child)?;
    }
    Ok(())
}

fn child_schemas(schema: &Schema) -> impl Iterator<Item = (&str, &Schema)> {
    let properties = schema
        .get("properties")
        .and_then(Value::as_object)
        .into_iter()
        .flatten()
        .map(|(name, child)| (name.as_str(), child));
    let variants = schema
        .get("oneOf")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .map(|child| ("oneOf", child));
    let nested = ["items", "additionalProperties"]
        .into_iter()
        .filter_map(|keyword| Some((keyword, schema.get(keyword)?)));
    properties
        .chain(variants)
        .chain(nested)
        .filter_map(|(name, child)| Some((name, child.as_object()?)))
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn check(definition: Value) -> Result<Vec<(String, String)>, String> {
        checked_types(&json!({"$defs": {"Thing": definition}}))
    }

    fn checked_as(rust_type: &str) -> Result<Vec<(String, String)>, String> {
        Ok(vec![("Thing".into(), rust_type.into())])
    }

    #[test]
    fn supported_limits_get_a_checked_type() {
        assert_eq!(
            check(json!({"type": "integer", "minimum": 5, "maximum": 9})),
            checked_as("crate::checked::Bounded<5, 9>")
        );
        assert_eq!(
            check(json!({"type": "array", "minItems": 1, "items": {"$ref": "#/$defs/Id"}})),
            checked_as("crate::checked::NonEmpty<crate::Id>")
        );
    }

    #[test]
    fn limits_that_typify_enforces_need_nothing() {
        let schema = json!({"type": "object", "properties": {
            "count": {"type": "integer", "minimum": 0},
            "name": {"type": "string", "minLength": 1, "pattern": "^a"},
        }});
        assert_eq!(check(schema), Ok(vec![]));
    }

    #[test]
    fn limits_that_rust_would_ignore_are_refused() {
        for ignored in [
            json!({"type": "integer", "maximum": 9}),
            json!({"type": "integer", "minimum": 5}),
            json!({"type": "integer", "minimum": 0, "maximum": 9, "multipleOf": 3}),
            json!({"type": "array", "minItems": 2, "items": {"$ref": "#/$defs/Id"}}),
            json!({"type": "array", "uniqueItems": true}),
            json!({"type": "string", "format": "email"}),
        ] {
            let nested = [
                json!({"type": "object", "properties": {"field": ignored}}),
                json!({"oneOf": [{"type": "object", "properties": {"field": ignored}}]}),
                json!({"type": "array", "items": ignored}),
                json!({"type": "object", "additionalProperties": ignored}),
            ];
            assert!(check(ignored.clone()).is_err(), "{ignored}");
            for schema in nested {
                assert!(check(schema.clone()).is_err(), "{schema}");
            }
        }
    }

    #[test]
    fn a_field_can_be_named_like_a_keyword() {
        let schema = json!({"type": "object", "properties": {"maximum": {"type": "string"}}});
        assert_eq!(check(schema), Ok(vec![]));
    }
}
