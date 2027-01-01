//! Who should send logs: one machine that a person names, or a whole list from an inventory.

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};
use siem_contracts::checked::Bounded;
use siem_contracts::settings::find_record;
use siem_contracts::{
    Entity, ExpectedSender, InterfaceError, NonEmptyText, Result, SchemaVersion, SettingEditor,
    SettingName, SourceId, kv_keys,
};

use crate::silence_checker::expected_senders;

const MOST_MACHINES: usize = 5_000;
/// DNS allows no more.
pub(crate) const LONGEST_NAME: usize = 253;

type Minutes = Bounded<1, 525_600>;

/// Somebody who should send logs from now on, or no longer.
#[derive(Deserialize)]
pub struct WatchRequest {
    source_id: SourceId,
    /// None for the whole source.
    hostname: Option<NonEmptyText>,
    silent_after_minutes: Minutes,
    is_retired: bool,
}

/// All machines that an inventory has for one source.
#[derive(Deserialize)]
pub struct InventoryList {
    pub source_id: SourceId,
    pub silent_after_minutes: Minutes,
    /// One name in each line. Empty lines and those that start with # do not count.
    pub machines: String,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct ImportReport {
    /// Among them are those that were retired and are back.
    pub new: usize,
    pub changed: usize,
    pub unchanged: usize,
    /// They are watched, and the list does not have them. An import retires nobody, because a list can be incomplete and
    /// an attacker could take a machine out of it.
    pub not_in_the_list: Vec<String>,
}

#[derive(Debug, thiserror::Error)]
pub enum ImportError {
    #[error("Line {line} is not the name of a machine: {text}")]
    NotAName { line: usize, text: String },
    #[error("The list has no machines")]
    Empty,
    #[error("The list has {0} machines, and the most is {MOST_MACHINES}")]
    TooMany(usize),
    #[error(transparent)]
    Interface(#[from] InterfaceError),
}

/// It counts as heard from now.
pub async fn watch(editor: &SettingEditor<'_>, request: WatchRequest) -> Result<()> {
    let sender = ExpectedSender {
        schema_version: version_1(),
        source_id: request.source_id,
        entity: request.hostname.map(|name| machine(&name)),
        silent_after_minutes: request.silent_after_minutes,
        expected_since: editor.clock.now(),
        is_retired: request.is_retired,
    };
    save(editor, &sender).await
}

/// Watches every machine of the list. If it stops halfway, the same import can simply run again.
pub async fn import_inventory(
    editor: &SettingEditor<'_>,
    list: &InventoryList,
) -> std::result::Result<ImportReport, ImportError> {
    let names = names(&list.machines)?;
    let mut report = ImportReport {
        not_in_the_list: watched_machines(editor, &list.source_id)
            .await?
            .into_iter()
            .filter(|name| !names.contains(name))
            .collect(),
        ..ImportReport::default()
    };
    for name in &names {
        let name = name.parse().expect("it is not empty");
        import_machine(editor, list, &name, &mut report).await?;
    }
    Ok(report)
}

async fn import_machine(
    editor: &SettingEditor<'_>,
    list: &InventoryList,
    name: &NonEmptyText,
    report: &mut ImportReport,
) -> Result<()> {
    let entity = machine(name);
    let key = kv_keys::expected_sender(&list.source_id, Some(&entity));
    let known: Option<ExpectedSender> = find_record(editor.kv, &key).await?;
    let known = known.filter(|sender| !sender.is_retired);
    let count = match &known {
        None => &mut report.new,
        Some(sender) if sender.silent_after_minutes == list.silent_after_minutes => {
            report.unchanged += 1;
            return Ok(());
        }
        Some(_) => &mut report.changed,
    };
    *count += 1;
    let sender = ExpectedSender {
        schema_version: version_1(),
        source_id: list.source_id.clone(),
        entity: Some(entity),
        silent_after_minutes: list.silent_after_minutes,
        // A daily import must not make a silent machine look alive.
        expected_since: known.map_or_else(|| editor.clock.now(), |sender| sender.expected_since),
        is_retired: false,
    };
    save(editor, &sender).await
}

async fn save(editor: &SettingEditor<'_>, sender: &ExpectedSender) -> Result<()> {
    let key = kv_keys::expected_sender(&sender.source_id, sender.entity.as_ref());
    editor.save(SettingName::ExpectedSender, &key, sender).await
}

async fn watched_machines(editor: &SettingEditor<'_>, source_id: &SourceId) -> Result<Vec<String>> {
    let senders = expected_senders(editor.kv).await?.into_iter();
    let watched = senders.filter(|it| it.source_id == *source_id && !it.is_retired);
    let names = watched.filter_map(|sender| Some(sender.entity?.value.to_string()));
    Ok(names.collect())
}

/// Refuses the whole list for one bad line, because a table with other columns would give wrong names.
fn names(text: &str) -> std::result::Result<BTreeSet<String>, ImportError> {
    let mut names = BTreeSet::new();
    for (line, text) in (1..).zip(text.lines()) {
        let name = text.trim();
        if name.is_empty() || name.starts_with('#') {
            continue;
        }
        let can_be_in_a_name = |it: char| it.is_alphanumeric() || ['.', '-', '_'].contains(&it);
        if name.len() > LONGEST_NAME || !name.chars().all(can_be_in_a_name) {
            let text = name.chars().take(100).collect();
            return Err(ImportError::NotAName { line, text });
        }
        names.insert(name.to_lowercase());
    }
    match names.len() {
        0 => Err(ImportError::Empty),
        count if count > MOST_MACHINES => Err(ImportError::TooMany(count)),
        _ => Ok(names),
    }
}

/// In lowercase, because parsers write the entities of events like that.
fn machine(name: &NonEmptyText) -> Entity {
    Entity {
        type_: "hostname".parse().expect("a valid type"),
        value: name.to_lowercase().parse().expect("it is not empty"),
    }
}

pub(crate) fn version_1() -> SchemaVersion {
    SchemaVersion::try_from(1).expect("version 1 exists")
}
