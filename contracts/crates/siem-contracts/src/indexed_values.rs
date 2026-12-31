//! The values by which people find events. Parsers write them, and whoever searches must write a value in the same way.

use std::net::IpAddr;

use crate::interfaces::Kv;
use crate::settings::find_record;
use crate::{Comparison, Entity, EntityType, IndexType, IndexTypesSetting, Result, kv_keys};

pub async fn index_types(kv: &dyn Kv) -> Result<Vec<IndexType>> {
    let setting: Option<IndexTypesSetting> = find_record(kv, &kv_keys::index_types()).await?;
    Ok(setting.map_or(Vec::new(), |setting| setting.index_types))
}

/// Gives equal things equal text, so that those from different sources are found together. With `Ip`, whatever is not an
/// address is left out. CloudTrail, for example, can have a service name there.
pub fn normalize(comparison: Comparison, value: &str) -> Option<String> {
    let value = value.trim();
    if value.is_empty() {
        return None;
    }
    match comparison {
        Comparison::Ip => {
            let address: IpAddr = value.parse().ok()?;
            Some(address.to_canonical().to_string())
        }
        Comparison::IgnoreCase => Some(value.to_lowercase()),
        Comparison::Exact => Some(value.to_owned()),
    }
}

/// What somebody means who writes this text: one value for each type that it can be of. Without a type, all count.
pub fn wanted_values(types: &[IndexType], wanted: Option<&EntityType>, text: &str) -> Vec<Entity> {
    let wanted = types
        .iter()
        .filter(|it| wanted.is_none_or(|wanted| it.name == *wanted));
    let values = wanted.filter_map(|index_type| {
        let value = normalize(index_type.comparison, text)?;
        Some(Entity {
            type_: index_type.name.clone(),
            value: value.try_into().ok()?,
        })
    });
    values.collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn each_kind_of_value_has_its_own_comparison() {
        for (comparison, value, expected) in [
            (Comparison::Ip, " 192.0.2.1 ", Some("192.0.2.1")),
            (Comparison::Ip, "web-1", None),
            (
                Comparison::IgnoreCase,
                "A@Example.com",
                Some("a@example.com"),
            ),
            (Comparison::Exact, "/Login?q=A", Some("/Login?q=A")),
            (Comparison::Exact, " ", None),
        ] {
            assert_eq!(normalize(comparison, value).as_deref(), expected);
        }
    }

    #[test]
    fn typed_text_is_compared_like_the_values_in_logs() {
        let types = include_str!("../../../fixtures/golden/index_types.json");
        let types: IndexTypesSetting = serde_json::from_str(types).unwrap();
        let types = types.index_types;
        let wanted = |type_: Option<&str>, text: &str| -> Vec<(String, String)> {
            let type_ = type_.map(|name| name.parse().unwrap());
            let values = wanted_values(&types, type_.as_ref(), text);
            let pairs = values.iter();
            pairs
                .map(|it| (it.type_.to_string(), it.value.to_string()))
                .collect()
        };
        let one = |type_: &str, value: &str| [(type_.to_owned(), value.to_owned())];
        assert_eq!(
            wanted(Some("email"), " Ann@Example.com "),
            one("email", "ann@example.com")
        );
        assert_eq!(wanted(Some("ip"), "::ffff:10.0.0.1"), one("ip", "10.0.0.1"));
        assert_eq!(wanted(Some("ip"), "ann@example.com"), []);
        assert_eq!(wanted(None, " "), []);
        assert_eq!(wanted(None, "10.0.0.1").len(), types.len());
        let found = wanted(None, "ann@example.com");
        assert!(!found.iter().any(|(type_, _)| type_ == "ip"));
    }
}
