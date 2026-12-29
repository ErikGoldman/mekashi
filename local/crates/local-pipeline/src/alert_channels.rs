use std::collections::VecDeque;
use std::net::SocketAddr;
use std::sync::Mutex;

use console::{ChannelError, save_channel};
use local_adapters::LocalSecrets;
use serde::Deserialize;
use serde_json::{Value, json};
use siem_contracts::interfaces::Kv;
use siem_contracts::settings::find_record;
use siem_contracts::{
    AlertChannel, AlertPayload, ErrorKind, Id, InterfaceError, NonEmptyText, SchemaVersion, kv_keys,
};
use uuid::Uuid;

/// Where the page receives alerts itself, so that a person sees what a channel gets.
pub const RECEIVER_PATH: &str = "/api/received-alerts";

const OWN_CHANNEL: &str = "this-page";
const RECEIVED_SHOWN: usize = 50;

#[derive(Deserialize)]
pub struct NewChannel {
    name: NonEmptyText,
    url: NonEmptyText,
    /// Sent as the Authorization header.
    authorization: Option<NonEmptyText>,
    payload: AlertPayload,
}

pub async fn add_channel(
    kv: &dyn Kv,
    secrets: &LocalSecrets,
    new: NewChannel,
) -> Result<Id, ChannelError> {
    let channel_id = Id::try_from(Uuid::new_v4().to_string()).expect("hex digits and hyphens");
    let secret_name = |of: &str| -> NonEmptyText {
        let name = format!("alert-channel-{}-{of}", channel_id.as_str());
        name.parse().expect("it is not empty")
    };
    let url_ref = secret_name("url");
    secrets.put(&url_ref, &new.url).await?;
    let mut authorization_ref = None;
    if let Some(authorization) = new.authorization {
        let name = secret_name("authorization");
        secrets.put(&name, &authorization).await?;
        authorization_ref = Some(name);
    }
    let channel = AlertChannel {
        schema_version: SchemaVersion::try_from(1).expect("version 1 exists"),
        channel_id: channel_id.clone(),
        name: new.name,
        enabled: true,
        url_ref,
        authorization_ref,
        payload: new.payload,
    };
    save_channel(kv, &channel).await?;
    Ok(channel_id)
}

pub async fn enable_channel(kv: &dyn Kv, id: &Id, enabled: bool) -> Result<(), ChannelError> {
    let found = find_record(kv, &kv_keys::alert_channel(id)).await?;
    let mut channel: AlertChannel =
        found.ok_or_else(|| InterfaceError::new(ErrorKind::NotFound, id.as_str()))?;
    channel.enabled = enabled;
    save_channel(kv, &channel).await
}

/// Creates the channel to the page itself, unless it exists. Its address changes with the port.
pub async fn install_own_channel(
    kv: &dyn Kv,
    secrets: &LocalSecrets,
    page: SocketAddr,
) -> Result<(), ChannelError> {
    let url_ref = "alert-channel-this-page-url";
    let url = format!("http://{page}{RECEIVER_PATH}");
    secrets.put(url_ref, &url).await?;
    let channel_id = Id::try_from(OWN_CHANNEL).expect("letters and a hyphen");
    let existing: Option<AlertChannel> =
        find_record(kv, &kv_keys::alert_channel(&channel_id)).await?;
    if existing.is_some() {
        return Ok(());
    }
    let channel = AlertChannel {
        schema_version: SchemaVersion::try_from(1).expect("version 1 exists"),
        channel_id,
        name: "This page".parse().expect("it is not empty"),
        enabled: true,
        url_ref: url_ref.parse().expect("it is not empty"),
        authorization_ref: None,
        payload: own_payload(),
    };
    save_channel(kv, &channel).await
}

fn own_payload() -> AlertPayload {
    let payload = json!({
        "alert_id": "{{alert_id}}", "severity": "{{severity}}", "text": "{{title}}: {{body}}",
    });
    serde_json::from_value(payload).expect("an object")
}

/// What came in through [`RECEIVER_PATH`]. It is gone after a restart.
#[derive(Default)]
pub struct ReceivedAlerts(Mutex<VecDeque<Value>>);

impl ReceivedAlerts {
    pub fn add(&self, body: Value) {
        let mut received = self.0.lock().unwrap();
        received.push_front(body);
        received.truncate(RECEIVED_SHOWN);
    }

    /// Newest first.
    pub fn all(&self) -> VecDeque<Value> {
        self.0.lock().unwrap().clone()
    }
}
