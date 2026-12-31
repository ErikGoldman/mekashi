use siem_contracts::interfaces::{Kv, Secrets, Webhooks};
use siem_contracts::settings::all_records;
use siem_contracts::{
    Alert, AlertChannel, InterfaceError, Result, SettingEditor, SettingName, kv_keys,
};

use crate::payload::{self, UnknownPlaceholder};

#[derive(Debug, thiserror::Error)]
pub enum ChannelError {
    #[error(transparent)]
    Placeholder(#[from] UnknownPlaceholder),
    #[error(transparent)]
    Interface(#[from] InterfaceError),
}

/// Every channel, also one that is not enabled, in the order of their IDs.
pub async fn channels(kv: &dyn Kv) -> Result<Vec<AlertChannel>> {
    all_records(kv, kv_keys::ALERT_CHANNELS).await
}

/// The secrets that the channel names must exist already.
pub async fn save_channel(
    editor: &SettingEditor<'_>,
    channel: &AlertChannel,
) -> std::result::Result<(), ChannelError> {
    payload::check(&channel.payload)?;
    let key = kv_keys::alert_channel(&channel.channel_id);
    Ok(editor
        .save(SettingName::AlertChannel, &key, channel)
        .await?)
}

/// Succeeds only if the channel accepted the alert.
pub(crate) async fn post(
    channel: &AlertChannel,
    alert: &Alert,
    secrets: &dyn Secrets,
    webhooks: &dyn Webhooks,
) -> std::result::Result<(), ChannelError> {
    let body = payload::fill(&channel.payload, alert)?;
    let url = secrets.get(&channel.url_ref).await?;
    let authorization = match &channel.authorization_ref {
        Some(name) => Some(secrets.get(name).await?),
        None => None,
    };
    Ok(webhooks.post(&url, authorization.as_deref(), &body).await?)
}
