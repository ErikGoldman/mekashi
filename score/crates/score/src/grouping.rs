use siem_contracts::interfaces::Kv;
use siem_contracts::settings::{all_records, find_record};
use siem_contracts::{
    CommonEntity, Entity, EntityType, EntityTypeScope, GroupingSetting, InterfaceError, Result,
    SchemaVersion, SettingEditor, SettingName, kv_keys,
};

/// So that the record of a group stays small.
const MOST_SIGNALS_KEPT: u64 = 2_000;

#[derive(Debug, thiserror::Error)]
pub enum GroupingError {
    #[error("A group can keep at most {MOST_SIGNALS_KEPT} signals in total, and this is {0}")]
    KeepsTooMany(u64),
    #[error(transparent)]
    Interface(#[from] InterfaceError),
}

/// Applies until a person changes it.
fn default_grouping() -> GroupingSetting {
    let kept = || 250.try_into().expect("it is below the limit");
    GroupingSetting {
        schema_version: version_1(),
        scope: EntityTypeScope::Global,
        window_hours: 24.try_into().expect("it is below a year"),
        keep_severe: kept(),
        keep_newest: kept(),
    }
}

pub(crate) async fn grouping_of(kv: &dyn Kv, entity_type: &EntityType) -> Result<GroupingSetting> {
    let own = EntityTypeScope::EntityType(entity_type.clone());
    match find_record(kv, &kv_keys::grouping(&own)).await? {
        Some(setting) => Ok(setting),
        None => global_grouping(kv).await,
    }
}

async fn global_grouping(kv: &dyn Kv) -> Result<GroupingSetting> {
    let stored = find_record(kv, &kv_keys::grouping(&EntityTypeScope::Global)).await?;
    Ok(stored.unwrap_or_else(default_grouping))
}

/// What applies to everything, and then what differs for some types.
pub async fn groupings(kv: &dyn Kv) -> Result<Vec<GroupingSetting>> {
    let mut groupings = vec![global_grouping(kv).await?];
    let stored: Vec<GroupingSetting> = all_records(kv, kv_keys::GROUPINGS).await?;
    let of_types = stored
        .into_iter()
        .filter(|it| it.scope != EntityTypeScope::Global);
    groupings.extend(of_types);
    Ok(groupings)
}

/// It applies from the next signal on. Signals that are in a group already stay there.
pub async fn save_grouping(
    editor: &SettingEditor<'_>,
    setting: &GroupingSetting,
) -> std::result::Result<(), GroupingError> {
    let kept = u64::from(setting.keep_severe) + u64::from(setting.keep_newest);
    if kept > MOST_SIGNALS_KEPT {
        return Err(GroupingError::KeepsTooMany(kept));
    }
    let key = kv_keys::grouping(&setting.scope);
    Ok(editor.save(SettingName::Grouping, &key, setting).await?)
}

/// Removes what a person set for the scope, so that the type follows the global setting, or everything the default.
pub async fn reset_grouping(editor: &SettingEditor<'_>, scope: &EntityTypeScope) -> Result<()> {
    let key = kv_keys::grouping(scope);
    editor.remove(SettingName::Grouping, &key).await
}

pub async fn common_entities(kv: &dyn Kv) -> Result<Vec<CommonEntity>> {
    all_records(kv, kv_keys::COMMON_ENTITIES).await
}

/// It counts from the next signal about the entity on.
pub async fn mark_as_common(
    editor: &SettingEditor<'_>,
    entity: Entity,
    is_common: bool,
) -> Result<()> {
    let key = kv_keys::common_entity(&entity.type_, &entity.value);
    if !is_common {
        return editor.remove(SettingName::CommonEntity, &key).await;
    }
    let record = CommonEntity {
        schema_version: version_1(),
        entity,
    };
    editor.save(SettingName::CommonEntity, &key, &record).await
}

fn version_1() -> SchemaVersion {
    SchemaVersion::try_from(1).expect("version 1 exists")
}
