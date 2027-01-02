use std::collections::BTreeMap;
use std::fmt;

use serde::{Deserialize, Serialize};
use siem_contracts::event_fields::UNMAPPED;
use siem_contracts::{FieldPath, SourceId};

use super::{NotImported, Result, all_of, any_of, not_supported};
use crate::condition::{Condition, Scalar, Test};

const LOG_SOURCES: [&str; 3] = [
    include_str!("../../../../sigma/cloudtrail.json"),
    include_str!("../../../../sigma/google_workspace.json"),
    include_str!("../../../../sigma/syslog.json"),
];

/// What a Sigma rule says about the logs that it is for.
#[derive(Debug, PartialEq, Deserialize, Serialize)]
pub(super) struct LogSourceName {
    #[serde(skip_serializing_if = "Option::is_none")]
    product: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    service: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    category: Option<String>,
}

/// How the fields of a log are named in its events.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct LogSource {
    names: Vec<NamedLogs>,
    pub source_id: SourceId,
    /// Several if the parser puts the field into another place for some events.
    pub fields: BTreeMap<String, Vec<FieldPath>>,
    /// Lists in which each item has a name and a value. A rule reads the value with the name `x` as `<list>.x`.
    #[serde(default)]
    pub named_values: BTreeMap<String, NamedValues>,
    /// Where a rule looks for words without a field.
    #[serde(default)]
    words_in: Vec<FieldPath>,
    /// The parser leaves every other field under its own name. Otherwise a rule that names one is refused, because it
    /// would never find anything.
    keeps_other_fields: bool,
    /// The parser reads these and keeps them nowhere that a rule can see.
    #[serde(default)]
    not_kept: Vec<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct NamedLogs {
    logsource: LogSourceName,
    /// Which events of the source have this name. Without it, all of them.
    only: Option<Condition>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct NamedValues {
    pub list: FieldPath,
    pub name: FieldPath,
    /// The places for values of different types.
    pub values: Vec<FieldPath>,
}

/// The file that says what Sigma rules call the logs of a source and their fields. None if nobody has written it yet.
pub fn names_for_sigma(source_id: &SourceId) -> Option<&'static str> {
    let is_about_it = |text: &&str| LogSource::read(text).source_id == *source_id;
    LOG_SOURCES.into_iter().find(is_about_it)
}

/// The `logsource` of a rule for all events of a source, as JSON. None if no rule can be about it.
pub fn logsource_for_sigma(source_id: &SourceId) -> Option<String> {
    let source = LogSource::of(source_id)?;
    let of_all = source.names.iter().find(|it| it.only.is_none())?;
    Some(serde_json::to_string(&of_all.logsource).expect("names are valid JSON"))
}

impl LogSource {
    pub fn of(source_id: &SourceId) -> Option<Self> {
        names_for_sigma(source_id).map(Self::read)
    }

    fn read(text: &str) -> Self {
        serde_json::from_str(text).expect("a test reads them")
    }

    /// Also returns which of its events the name is for, if not all.
    pub fn named(name: &LogSourceName) -> Result<(Self, Option<Condition>)> {
        for text in LOG_SOURCES {
            let mut source = Self::read(text);
            let mut names = source.names.iter();
            if let Some(place) = names.position(|known| known.logsource == *name) {
                let only = source.names.swap_remove(place).only;
                return Ok((source, only));
            }
        }
        Err(NotImported::LogSource(name.to_string()))
    }

    /// The other way round than [`Self::places_of`].
    pub fn name_of(&self, place: &str) -> Option<String> {
        let mut named = self.fields.iter();
        if let Some((name, _)) =
            named.find(|(_, places)| places.iter().any(|it| it.as_str() == place))
        {
            return Some(name.clone());
        }
        let own_name = place.strip_prefix(UNMAPPED)?;
        self.places_of(own_name).ok().map(|_| own_name.to_owned())
    }

    pub fn places_of(&self, field: &str) -> Result<Vec<FieldPath>> {
        if let Some(places) = self.fields.get(field) {
            return Ok(places.clone());
        }
        let unknown = || not_supported(&format!("the field `{field}`"));
        let is_split_up = || {
            let mut known = self.fields.keys();
            known.any(|known| known.starts_with(&format!("{field}.")))
        };
        let is_lost = || self.not_kept.iter().any(|lost| lost == field);
        if !self.keeps_other_fields || field.is_empty() || is_lost() || is_split_up() {
            return Err(unknown());
        }
        let place = format!("unmapped.{field}").parse();
        Ok(vec![place.map_err(|_| unknown())?])
    }

    /// The field passes the test, wherever the parser put it.
    pub fn condition(&self, field: &str, test: &Test) -> Result<Condition> {
        if let Some((list, name)) = field.split_once('.')
            && let Some(named) = self.named_values.get(list)
        {
            return named.condition(name, test);
        }
        any_place(&self.places_of(field)?, test)
    }

    /// The test is passed by what people call the text of a log.
    pub fn condition_on_text(&self, test: &Test) -> Result<Condition> {
        if self.words_in.is_empty() {
            return Err(not_supported("words that can stand anywhere in a log"));
        }
        any_place(&self.words_in, test)
    }
}

impl NamedValues {
    fn condition(&self, name: &str, test: &Test) -> Result<Condition> {
        let has_name = Test::Is(Scalar::Text(name.to_owned()));
        let has_name = Condition::field(self.name.clone(), has_name);
        Ok(Condition::OneItem {
            of: self.list.clone(),
            is: Box::new(all_of(vec![has_name, any_place(&self.values, test)?])?),
        })
    }
}

fn any_place(places: &[FieldPath], test: &Test) -> Result<Condition> {
    let places = places.iter();
    any_of(
        places
            .map(|place| Condition::field(place.clone(), test.clone()))
            .collect(),
    )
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
