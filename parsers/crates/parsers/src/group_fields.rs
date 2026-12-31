use siem_contracts::interfaces::Kv;
use siem_contracts::settings::all_records;
use siem_contracts::{
    GroupFieldsSetting, Result, SettingEditor, SettingName, SourceId, SourceScope, kv_keys,
};

/// The fields for all sources, and those of each source that has its own list.
pub async fn group_field_settings(kv: &dyn Kv) -> Result<Vec<GroupFieldsSetting>> {
    all_records(kv, kv_keys::GROUP_FIELDS).await
}

/// New events use it in a moment. Older ones get it when they are replayed.
pub async fn save_group_fields(
    editor: &SettingEditor<'_>,
    setting: &GroupFieldsSetting,
) -> Result<()> {
    let key = kv_keys::group_fields(&setting.scope);
    editor.save(SettingName::GroupFields, &key, setting).await
}

/// The source uses the fields for all sources again.
pub async fn remove_own_group_fields(
    editor: &SettingEditor<'_>,
    source_id: SourceId,
) -> Result<()> {
    let key = kv_keys::group_fields(&SourceScope::Source(source_id));
    editor.remove(SettingName::GroupFields, &key).await
}
