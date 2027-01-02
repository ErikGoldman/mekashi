//! Sigma is a common format for detection rules (https://sigmahq.io). A rule is taken over as a whole or not at all, because
//! one that lost a part would look for something else without telling anybody.

mod correlation;
mod expression;
mod log_source;
mod rule_fields;

use std::collections::BTreeMap;
use std::num::{NonZeroU32, NonZeroU64};

use serde::Deserialize;
use serde::de::DeserializeOwned;
use serde_json::{Map, Value};
use siem_contracts::identity::sha256;
use siem_contracts::{Id, NonEmptyText, Severity};

use crate::Rule;
use crate::condition::{Condition, Test};
use crate::pattern::Pattern;
use correlation::{Counting, read_counting};
use expression::Expression;
use log_source::{LogSource, LogSourceName};

pub use log_source::{logsource_for_sigma, names_for_sigma};
pub use rule_fields::{RuleField, fields_in, named_fields};

const MAX_BYTES: usize = 64_000;
/// Of a rule that counts nothing. Each event that matches is a signal of its own, so the window only has to be the
/// same each time.
const WINDOW_SECONDS: NonZeroU32 = NonZeroU32::new(60).expect("it is not zero");

#[derive(Debug, thiserror::Error)]
pub enum NotImported {
    #[error("this is not a Sigma rule: {0}")]
    Form(String),
    #[error("the rule has more than {MAX_BYTES} bytes")]
    TooLarge,
    #[error("nobody has said yet how the fields of these logs are named here: {0}")]
    LogSource(String),
    #[error("the rule needs a level, because it decides how urgent a signal is")]
    NoLevel,
    #[error("this cannot be taken over: {0}")]
    NotSupported(String),
    #[error("the condition cannot be read: {0}")]
    Condition(String),
}

type Result<T> = std::result::Result<T, NotImported>;

/// What the outermost part of a rule says about all of it.
#[derive(Deserialize)]
struct Heading {
    title: NonEmptyText,
    id: Option<Id>,
    level: Option<Severity>,
}

#[derive(Deserialize)]
struct Search {
    id: Option<String>,
    name: Option<String>,
    logsource: LogSourceName,
    detection: Map<String, Value>,
}

/// The rule has version 1. Whoever stores it knows better.
pub fn read_sigma_rule(text: &str) -> Result<Rule> {
    if text.len() > MAX_BYTES {
        return Err(NotImported::TooLarge);
    }
    let documents: Vec<Value> = serde_saphyr::from_multiple(text).map_err(wrong_form)?;
    let is_correlation = |document: &Value| document.get("correlation").is_some();
    let (mut correlations, mut searches): (Vec<_>, Vec<_>) =
        documents.into_iter().partition(is_correlation);
    match (correlations.pop(), searches.pop()) {
        _ if !correlations.is_empty() || !searches.is_empty() => {
            Err(not_supported("several rules at once"))
        }
        (_, None) => Err(NotImported::Form("it says nothing to look for".to_owned())),
        (correlation, Some(search)) => read_rule(correlation, search),
    }
}

fn read_rule(correlation: Option<Value>, search: Value) -> Result<Rule> {
    let outermost = correlation.as_ref().unwrap_or(&search);
    let Heading { title, id, level } = read(outermost.clone())?;
    let search: Search = read(search)?;
    let (source, only) = LogSource::named(&search.logsource)?;
    let severity = level.ok_or(NotImported::NoLevel)?;
    let detection = read_detection(search.detection.clone(), &source)?;
    let completes = all_of(only.into_iter().chain([detection]).collect())?;
    let counting = correlation
        .map(|document| read_counting(document, &search, completes.clone(), &source))
        .transpose()?;
    let (window_seconds, after) = match counting {
        Some(Counting {
            window_seconds,
            after,
        }) => (window_seconds, Some(after)),
        None => (WINDOW_SECONDS, None),
    };
    let id = match &id {
        Some(id) => id.to_string(),
        None => sha256(title.as_bytes()).as_str()[..32].to_owned(),
    };
    Ok(Rule {
        rule_id: format!("sigma_{id}")
            .parse()
            .map_err(|_| NotImported::Form("its ID is too long".to_owned()))?,
        rule_version: NonZeroU64::MIN,
        title,
        source_id: source.source_id,
        severity,
        mandatory_alert: false,
        window_seconds,
        completes,
        after,
    })
}

fn read<T: DeserializeOwned>(document: Value) -> Result<T> {
    serde_json::from_value(document).map_err(wrong_form)
}

fn wrong_form(error: impl std::fmt::Display) -> NotImported {
    NotImported::Form(error.to_string())
}

fn read_detection(mut detection: Map<String, Value>, source: &LogSource) -> Result<Condition> {
    let expression = match detection.remove("condition") {
        Some(Value::String(text)) => Expression::read(&text)?,
        Some(_) => return Err(not_supported("several conditions in one rule")),
        None => return Err(NotImported::Condition("it is missing".to_owned())),
    };
    if detection.contains_key("timeframe") {
        return Err(not_supported("a time frame"));
    }
    let searches = detection.iter().map(|(name, search)| {
        let condition = read_search(search, source)?;
        Ok((name.as_str(), condition))
    });
    let searches = searches.collect::<Result<BTreeMap<_, _>>>()?;
    expression.with(&searches)
}

fn read_search(search: &Value, source: &LogSource) -> Result<Condition> {
    match search {
        Value::Object(fields) => {
            let tests = fields
                .iter()
                .map(|(key, value)| read_field(key, value, source));
            all_of(tests.collect::<Result<_>>()?)
        }
        Value::Array(choices) if choices.iter().all(Value::is_object) => {
            let choices = choices.iter().map(|choice| read_search(choice, source));
            any_of(choices.collect::<Result<_>>()?)
        }
        Value::Array(words) => {
            let tests = words.iter().map(|word| {
                let like = to_pattern(word, Place::Anywhere)?;
                source.condition_on_text(&Test::Like { like })
            });
            any_of(tests.collect::<Result<_>>()?)
        }
        _ => Err(not_supported("a search that is no list and has no fields")),
    }
}

/// Where in the text of a field a value stands.
#[derive(Clone, Copy)]
enum Place {
    Whole,
    Anywhere,
    Start,
    End,
}

impl Place {
    fn named(modifier: &str) -> Result<Self> {
        match modifier {
            "contains" => Ok(Self::Anywhere),
            "startswith" => Ok(Self::Start),
            "endswith" => Ok(Self::End),
            other => Err(not_supported(&format!("the modifier `{other}`"))),
        }
    }
}

fn read_field(key: &str, value: &Value, source: &LogSource) -> Result<Condition> {
    let mut modifiers = key.split('|');
    let field = modifiers.next().unwrap_or_default();
    let (place, needs_all) = match modifiers.collect::<Vec<_>>()[..] {
        [] => (Place::Whole, false),
        ["all"] => (Place::Whole, true),
        ["exists"] => {
            let exists = value.as_bool();
            let exists = exists.ok_or_else(|| not_supported("`exists` without yes or no"))?;
            return has_value(field, exists, source);
        }
        [place] => (Place::named(place)?, false),
        [place, "all"] => (Place::named(place)?, true),
        _ => return Err(not_supported(&format!("the modifiers of `{key}`"))),
    };
    let values = match value {
        Value::Array(values) => values.iter().collect(),
        one => vec![one],
    };
    let tests = values.into_iter().map(|value| match value {
        Value::Null => has_value(field, false, source),
        value => {
            let like = to_pattern(value, place)?;
            source.condition(field, &Test::Like { like })
        }
    });
    let tests = tests.collect::<Result<_>>()?;
    match needs_all {
        true => all_of(tests),
        false => any_of(tests),
    }
}

/// Sigma compares a number or a boolean by its text, and so does a pattern.
fn to_pattern(value: &Value, place: Place) -> Result<Pattern> {
    let text = match value {
        Value::String(text) => text.clone(),
        Value::Number(_) | Value::Bool(_) => value.to_string(),
        _ => return Err(not_supported("a value that is a list or has fields")),
    };
    let pattern = Pattern::from(text);
    Ok(match place {
        Place::Whole => pattern,
        Place::Anywhere => pattern.anywhere(),
        Place::Start => pattern.at_the_start(),
        Place::End => pattern.at_the_end(),
    })
}

fn has_value(field: &str, exists: bool, source: &LogSource) -> Result<Condition> {
    let somewhere = source.condition(field, &Test::Exists { exists: true })?;
    Ok(match exists {
        true => somewhere,
        false => Condition::Not(Box::new(somewhere)),
    })
}

fn all_of(parts: Vec<Condition>) -> Result<Condition> {
    one_or(Condition::All, parts)
}

fn any_of(parts: Vec<Condition>) -> Result<Condition> {
    one_or(Condition::Any, parts)
}

fn one_or(join: fn(Vec<Condition>) -> Condition, mut parts: Vec<Condition>) -> Result<Condition> {
    match parts.len() {
        0 => Err(not_supported("an empty list")),
        1 => Ok(parts.remove(0)),
        _ => Ok(join(parts)),
    }
}

fn not_supported(what: &str) -> NotImported {
    NotImported::NotSupported(what.to_owned())
}
