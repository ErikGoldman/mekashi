use std::collections::BTreeMap;
use std::fmt;

use serde::Deserialize;
use siem_contracts::{FieldPath, SourceId};

use super::{NotImported, Result, not_supported};

const LOG_SOURCES: [&str; 1] = [include_str!("../../../../sigma/cloudtrail.json")];

/// What a Sigma rule says about the logs that it is for.
#[derive(Debug, PartialEq, Deserialize)]
pub(super) struct LogSourceName {
    product: Option<String>,
    service: Option<String>,
    category: Option<String>,
}

/// How the fields of a log are named in its events.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct LogSource {
    logsource: LogSourceName,
    pub source_id: SourceId,
    /// Several if the parser puts the field into another place for some events.
    fields: BTreeMap<String, Vec<FieldPath>>,
    /// The parser reads these and keeps them nowhere that a rule can see.
    not_kept: Vec<String>,
}

impl LogSource {
    pub fn named(name: &LogSourceName) -> Result<Self> {
        let known = LOG_SOURCES
            .iter()
            .map(|text| -> Self { serde_json::from_str(text).expect("a test reads them") });
        let mut known = known.filter(|source| source.logsource == *name);
        known
            .next()
            .ok_or_else(|| NotImported::LogSource(name.to_string()))
    }

    /// The parser leaves every field that it does not know under its own name.
    pub fn places_of(&self, field: &str) -> Result<Vec<FieldPath>> {
        if let Some(places) = self.fields.get(field) {
            return Ok(places.clone());
        }
        let is_split_up = || {
            let mut known = self.fields.keys();
            known.any(|known| known.starts_with(&format!("{field}.")))
        };
        if field.is_empty() || self.not_kept.iter().any(|lost| lost == field) || is_split_up() {
            return Err(not_supported(&format!("the field `{field}`")));
        }
        let place = format!("unmapped.{field}").parse();
        Ok(vec![place.map_err(|_| {
            not_supported(&format!("the field `{field}`"))
        })?])
    }
}

impl fmt::Display for LogSourceName {
    fn fmt(&self, formatter: &mut fmt::Formatter) -> fmt::Result {
        let parts = [
            ("product", &self.product),
            ("service", &self.service),
            ("category", &self.category),
        ];
        let parts = parts.iter().filter_map(|(name, value)| {
            let value = value.as_ref()?;
            Some(format!("{name} {value}"))
        });
        write!(formatter, "{}", parts.collect::<Vec<_>>().join(", "))
    }
}
