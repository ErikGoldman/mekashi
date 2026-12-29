use std::collections::BTreeSet;
use std::net::IpAddr;

use serde_json::Value;
use siem_contracts::event_fields::values_at;
use siem_contracts::{Entity, EntityType, GroupField, NonEmptyText};

use crate::ParsedEvent;

/// Collects the values of the group fields, without duplicates, sorted by type and then value.
pub fn entities(event: &ParsedEvent, group_fields: &[GroupField]) -> Vec<Entity> {
    let ocsf = serde_json::to_value(&event.ocsf).expect("OCSF fields are valid JSON");
    let mut found: BTreeSet<(&str, String)> = BTreeSet::new();
    for group_field in group_fields {
        let values = values_at(&ocsf, &event.unmapped, &group_field.field);
        let entity_type = &group_field.entity_type;
        found.extend(
            values
                .iter()
                .filter_map(|value| normalize(entity_type, &text_of(value)?))
                .map(|value| (entity_type.as_str(), value)),
        );
    }
    found
        .into_iter()
        .map(|(entity_type, value)| Entity {
            type_: EntityType::try_from(entity_type).expect("it comes from a group field"),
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

/// Gives equal things equal text, so that signals from different sources group together. An `ip`
/// that is not an address is left out. CloudTrail, for example, can have a service name there.
fn normalize(entity_type: &EntityType, value: &str) -> Option<String> {
    let value = value.trim();
    if entity_type.as_str() == "ip" {
        let address: IpAddr = value.parse().ok()?;
        return Some(address.to_canonical().to_string());
    }
    (!value.is_empty()).then(|| value.to_lowercase())
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn found(ocsf_extra: Value, unmapped: Value, fields: &[(&str, &str)]) -> Vec<(String, String)> {
        let mut ocsf = json!({
            "category_uid": 0, "class_uid": 0, "activity_id": 0, "type_uid": 0, "severity_id": 1,
            "metadata": {"version": "1.3.0", "product": {"name": "p", "vendor_name": "v"}},
        });
        let extra = ocsf_extra.as_object().unwrap().clone();
        ocsf.as_object_mut().unwrap().extend(extra);
        let event = serde_json::from_value(json!({
            "event_time": "2026-01-15T00:00:00.000Z", "ocsf": ocsf, "unmapped": unmapped,
        }))
        .unwrap();
        let fields: Vec<GroupField> = fields
            .iter()
            .map(|(field, entity_type)| GroupField {
                field: field.parse().unwrap(),
                entity_type: entity_type.parse().unwrap(),
            })
            .collect();
        entities(&event, &fields)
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
