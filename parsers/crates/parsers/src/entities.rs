use std::collections::BTreeSet;

use serde_json::{Map, Value};
use siem_contracts::event_fields::values_at;
use siem_contracts::indexed_values::normalize;
use siem_contracts::{Comparison, Entity, EntityType, FieldPath, GroupField, NonEmptyText};

/// A field of events, and what its values are.
pub(crate) struct Place<'a> {
    pub field: &'a FieldPath,
    pub type_: &'a EntityType,
    pub comparison: Comparison,
}

/// The values that signals are grouped by.
pub(crate) fn entities(
    ocsf: &Value,
    unmapped: &Map<String, Value>,
    group_fields: &[GroupField],
) -> Vec<Entity> {
    let places = group_fields.iter().map(|group_field| Place {
        field: &group_field.field,
        type_: &group_field.entity_type,
        comparison: match group_field.entity_type.as_str() {
            "ip" => Comparison::Ip,
            _ => Comparison::IgnoreCase,
        },
    });
    typed_values(ocsf, unmapped, places)
}

/// Collects the values at these places, without duplicates, sorted by type and then value.
pub(crate) fn typed_values<'a>(
    ocsf: &Value,
    unmapped: &Map<String, Value>,
    places: impl Iterator<Item = Place<'a>>,
) -> Vec<Entity> {
    let mut found: BTreeSet<(&str, String)> = BTreeSet::new();
    for place in places {
        let values = values_at(ocsf, unmapped, place.field);
        found.extend(
            values
                .iter()
                .filter_map(|value| normalize(place.comparison, &text_of(value)?))
                .map(|value| (place.type_.as_str(), value)),
        );
    }
    found
        .into_iter()
        .map(|(type_, value)| Entity {
            type_: EntityType::try_from(type_).expect("it comes from a setting"),
            value: NonEmptyText::try_from(value).expect("empty values are left out"),
        })
        .collect()
}

fn text_of(value: &Value) -> Option<String> {
    match value {
        Value::String(text) => Some(text.clone()),
        Value::Number(number) => Some(number.to_string()),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn found(ocsf: Value, unmapped: Value, fields: &[(&str, &str)]) -> Vec<(String, String)> {
        let fields: Vec<GroupField> = fields
            .iter()
            .map(|(field, entity_type)| GroupField {
                field: field.parse().unwrap(),
                entity_type: entity_type.parse().unwrap(),
            })
            .collect();
        entities(&ocsf, unmapped.as_object().unwrap(), &fields)
            .iter()
            .map(|entity| (entity.type_.to_string(), entity.value.to_string()))
            .collect()
    }

    fn pairs(expected: &[(&str, &str)]) -> Vec<(String, String)> {
        let owned = |(a, b): &(&str, &str)| ((*a).to_owned(), (*b).to_owned());
        expected.iter().map(owned).collect()
    }

    #[test]
    fn equal_things_get_one_entity() {
        let ocsf = json!({"user": {"name": " Alice "}, "actor": {"user": {"name": "ALICE"}}});
        let fields = [("user.name", "user"), ("actor.user.name", "user")];
        assert_eq!(found(ocsf, json!({}), &fields), pairs(&[("user", "alice")]));
    }

    #[test]
    fn addresses_have_one_form_and_other_text_is_no_address() {
        let ocsf = json!({"a": "2001:DB8:0::1", "b": "::ffff:192.0.2.1", "c": "ec2.amazonaws.com"});
        let fields = [("a", "ip"), ("b", "ip"), ("c", "ip")];
        let expected = pairs(&[("ip", "192.0.2.1"), ("ip", "2001:db8::1")]);
        assert_eq!(found(ocsf, json!({}), &fields), expected);
    }

    #[test]
    fn lists_and_unmapped_fields_are_searched() {
        let ocsf = json!({"resources": [{"uid": "B"}, {"uid": 7}, {"other": 1}]});
        let unmapped = json!({"host": {"id": "H"}, "empty": "", "null": null});
        let fields = [
            ("resources.uid", "resource"),
            ("unmapped.host.id", "host"),
            ("unmapped.empty", "host"),
            ("unmapped.null", "host"),
            ("missing.path", "host"),
        ];
        let expected = pairs(&[("host", "h"), ("resource", "7"), ("resource", "b")]);
        assert_eq!(found(ocsf, unmapped, &fields), expected);
    }
}
