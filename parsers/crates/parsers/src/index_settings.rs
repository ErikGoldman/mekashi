//! What people can search for: the kinds of values, and the places where each source has them.

use std::collections::{BTreeMap, BTreeSet};

use serde::Serialize;
use serde_json::{Map, Value};
use siem_contracts::event_fields::UNMAPPED;
use siem_contracts::indexed_values::index_types;
use siem_contracts::interfaces::Kv;
use siem_contracts::settings::all_records;
use siem_contracts::{
    Entity, EntityType, Event, FieldPath, IndexField, IndexFieldsSetting, IndexType,
    IndexTypesSetting, IndexedPlace, InterfaceError, SettingEditor, SettingName, kv_keys,
};

use crate::entities::{Place, typed_values};

const EXAMPLES_OF_A_FIELD: usize = 3;

#[derive(Debug, thiserror::Error)]
pub enum IndexSettingError {
    #[error(transparent)]
    Interface(#[from] InterfaceError),
    #[error("{} is there twice", .0.as_str())]
    NamedTwice(EntityType),
    #[error("{} is still used by {}, so remove it there first", .0.as_str(), .1.as_str())]
    StillUsed(EntityType, FieldPath),
    #[error("there is no index type {}", .0.as_str())]
    UnknownType(EntityType),
}

/// Leaves out places of a type that does not exist, which can only be there if two people change settings at once.
pub(crate) fn indexed_places(
    fields: impl Iterator<Item = IndexField>,
    types: &[IndexType],
) -> Vec<IndexedPlace> {
    let with_comparison = |IndexField { field, index_type }| {
        let comparison = types.iter().find(|it| it.name == index_type)?.comparison;
        Some(IndexedPlace {
            field,
            index_type,
            comparison,
        })
    };
    fields.filter_map(with_comparison).collect()
}

/// The values that people can search for.
pub(crate) fn indexed_values(
    ocsf: &Value,
    unmapped: &Map<String, Value>,
    places: &[IndexedPlace],
) -> Vec<Entity> {
    let places = places.iter().map(|place| Place {
        field: &place.field,
        type_: &place.index_type,
        comparison: place.comparison,
    });
    typed_values(ocsf, unmapped, places)
}

/// A type that some place still uses cannot go away.
pub async fn save_index_types(
    editor: &SettingEditor<'_>,
    setting: &IndexTypesSetting,
) -> Result<(), IndexSettingError> {
    let mut names = BTreeSet::new();
    for index_type in &setting.index_types {
        if !names.insert(&index_type.name) {
            return Err(IndexSettingError::NamedTwice(index_type.name.clone()));
        }
    }
    for used in index_field_settings(editor.kv).await? {
        for IndexField { field, index_type } in used.index_fields {
            if !names.contains(&index_type) {
                return Err(IndexSettingError::StillUsed(index_type, field));
            }
        }
    }
    let key = kv_keys::index_types();
    Ok(editor.save(SettingName::IndexTypes, &key, setting).await?)
}

/// The places for all sources, and those that single sources have in addition.
pub async fn index_field_settings(kv: &dyn Kv) -> siem_contracts::Result<Vec<IndexFieldsSetting>> {
    all_records(kv, kv_keys::INDEX_FIELDS).await
}

/// New events use it in a moment. Older ones get it when they are replayed.
pub async fn save_index_fields(
    editor: &SettingEditor<'_>,
    setting: &IndexFieldsSetting,
) -> Result<(), IndexSettingError> {
    let types = index_types(editor.kv).await?;
    let is_unknown = |field: &&IndexField| types.iter().all(|it| it.name != field.index_type);
    if let Some(field) = setting.index_fields.iter().find(is_unknown) {
        return Err(IndexSettingError::UnknownType(field.index_type.clone()));
    }
    let key = kv_keys::index_fields(&setting.scope);
    Ok(editor.save(SettingName::IndexFields, &key, setting).await?)
}

/// A field that events of a source have.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct FoundField {
    pub field: FieldPath,
    pub examples: Vec<String>,
}

/// All fields of these events, so that a person can pick one and never has to write a path.
pub fn fields_of(events: &[Event]) -> Vec<FoundField> {
    let mut found = BTreeMap::new();
    for event in events {
        let ocsf = serde_json::to_value(&event.ocsf).expect("OCSF fields are valid JSON");
        note_fields(&ocsf, "", &mut found);
        let unmapped = event.unmapped.clone().into();
        note_fields(&unmapped, UNMAPPED.trim_end_matches('.'), &mut found);
    }
    let with_path = |(path, examples): (String, Vec<String>)| {
        // The path is no path if a name has other characters than letters, digits, _ and -.
        let field = FieldPath::try_from(path).ok()?;
        Some(FoundField { field, examples })
    };
    found.into_iter().filter_map(with_path).collect()
}

fn note_fields(value: &Value, path: &str, found: &mut BTreeMap<String, Vec<String>>) {
    match value {
        Value::Object(fields) => {
            // With a point in its name, a field would have the path of another one.
            for (name, value) in fields.iter().filter(|(name, _)| !name.contains('.')) {
                let separator = if path.is_empty() { "" } else { "." };
                note_fields(value, &format!("{path}{separator}{name}"), found);
            }
        }
        Value::Array(items) => items.iter().for_each(|item| note_fields(item, path, found)),
        Value::String(text) => note_example(path, text.clone(), found),
        Value::Number(number) => note_example(path, number.to_string(), found),
        Value::Null | Value::Bool(_) => {}
    }
}

fn note_example(path: &str, example: String, found: &mut BTreeMap<String, Vec<String>>) {
    let examples = found.entry(path.to_owned()).or_default();
    if examples.len() < EXAMPLES_OF_A_FIELD && !example.is_empty() && !examples.contains(&example) {
        examples.push(example);
    }
}

/// What the index would get of these events, without duplicates.
pub fn preview_index(events: &[Event], fields: &[IndexField], types: &[IndexType]) -> Vec<Entity> {
    let places = indexed_places(fields.iter().cloned(), types);
    let mut values = Vec::new();
    for event in events {
        let ocsf = serde_json::to_value(&event.ocsf).expect("OCSF fields are valid JSON");
        for value in indexed_values(&ocsf, &event.unmapped, &places) {
            if !values.contains(&value) {
                values.push(value);
            }
        }
    }
    values
}
