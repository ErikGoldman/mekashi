use serde_json::{Map, Value};
use siem_contracts::{Alert, AlertPayload};

const OPEN: &str = "{{";
const CLOSE: &str = "}}";

#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[error("the payload has an unknown placeholder: {0}")]
pub struct UnknownPlaceholder(String);

#[derive(Clone, Copy)]
enum Placeholder {
    AlertId,
    Kind,
    Severity,
    Title,
    Body,
    Link,
    CreatedAt,
}

enum Part<'a> {
    Text(&'a str),
    Placeholder(Placeholder),
}

impl Placeholder {
    fn named(name: &str) -> Option<Self> {
        Some(match name {
            "alert_id" => Self::AlertId,
            "kind" => Self::Kind,
            "severity" => Self::Severity,
            "title" => Self::Title,
            "body" => Self::Body,
            "link" => Self::Link,
            "created_at" => Self::CreatedAt,
            _ => return None,
        })
    }

    fn value(self, alert: &Alert) -> String {
        match self {
            Self::AlertId => alert.alert_id.to_string(),
            Self::Kind => alert.kind.to_string(),
            Self::Severity => alert.severity.to_string(),
            Self::Title => alert.title.to_string(),
            Self::Body => alert.body.to_string(),
            Self::Link => alert
                .link
                .as_ref()
                .map(ToString::to_string)
                .unwrap_or_default(),
            Self::CreatedAt => alert.created_at.to_string(),
        }
    }
}

pub(crate) fn check(payload: &AlertPayload) -> Result<(), UnknownPlaceholder> {
    payload.values().try_for_each(check_value)
}

fn check_value(value: &Value) -> Result<(), UnknownPlaceholder> {
    match value {
        Value::String(text) => parts(text).map(|_| ()),
        Value::Array(items) => items.iter().try_for_each(check_value),
        Value::Object(fields) => fields.values().try_for_each(check_value),
        Value::Null | Value::Bool(_) | Value::Number(_) => Ok(()),
    }
}

/// Replaces the placeholders inside the text values. The alert can hold text of an attacker, so it is never
/// read as JSON or as a placeholder.
pub(crate) fn fill(payload: &AlertPayload, alert: &Alert) -> Result<Value, UnknownPlaceholder> {
    Ok(Value::Object(fill_fields(payload, alert)?))
}

fn fill_fields(
    fields: &Map<String, Value>,
    alert: &Alert,
) -> Result<Map<String, Value>, UnknownPlaceholder> {
    let filled = fields.iter().map(|(name, value)| {
        let value = fill_value(value, alert)?;
        Ok((name.clone(), value))
    });
    filled.collect()
}

fn fill_value(value: &Value, alert: &Alert) -> Result<Value, UnknownPlaceholder> {
    Ok(match value {
        Value::String(text) => Value::String(fill_text(text, alert)?),
        Value::Array(items) => {
            let filled: Result<_, _> = items.iter().map(|item| fill_value(item, alert)).collect();
            Value::Array(filled?)
        }
        Value::Object(fields) => Value::Object(fill_fields(fields, alert)?),
        Value::Null | Value::Bool(_) | Value::Number(_) => value.clone(),
    })
}

fn fill_text(text: &str, alert: &Alert) -> Result<String, UnknownPlaceholder> {
    let filled = parts(text)?.into_iter().map(|part| match part {
        Part::Text(text) => text.to_owned(),
        Part::Placeholder(placeholder) => placeholder.value(alert),
    });
    Ok(filled.collect())
}

fn parts(text: &str) -> Result<Vec<Part<'_>>, UnknownPlaceholder> {
    let mut parts = Vec::new();
    let mut rest = text;
    while let Some((before, after)) = rest.split_once(OPEN) {
        let unknown = || UnknownPlaceholder(rest[before.len()..].to_owned());
        let (name, after) = after.split_once(CLOSE).ok_or_else(unknown)?;
        let placeholder = Placeholder::named(name)
            .ok_or_else(|| UnknownPlaceholder(format!("{OPEN}{name}{CLOSE}")))?;
        parts.extend([Part::Text(before), Part::Placeholder(placeholder)]);
        rest = after;
    }
    parts.push(Part::Text(rest));
    Ok(parts)
}
