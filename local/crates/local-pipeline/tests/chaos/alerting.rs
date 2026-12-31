//! Which channels must have which alerts.

use std::collections::BTreeSet;

use console::save_channel;
use serde_json::json;
use siem_contracts::AlertChannel;

use crate::World;

const ENABLED: [&str; 2] = ["chat", "pager"];

pub async fn enable_channels(world: &World) {
    for name in ["chat", "disabled", "pager"] {
        world.secrets.insert(&format!("{name}-url"), name);
        let channel = json!({
            "schema_version": 1, "channel_id": name, "name": name,
            "enabled": ENABLED.contains(&name), "url_ref": format!("{name}-url"),
            "payload": { "id": "{{alert_id}}" },
        });
        let channel: AlertChannel = serde_json::from_value(channel).unwrap();
        save_channel(&world.editor(), &channel).await.unwrap();
    }
}

/// A channel can get an alert twice, but never one that nobody sent.
pub fn check_alerting(world: &World) {
    let sent = world.journal.alerts.ids();
    let expected: BTreeSet<_> = ENABLED
        .into_iter()
        .flat_map(|channel| sent.iter().map(|id| (channel.to_owned(), id.clone())))
        .collect();
    let posted = world.webhooks.posted().into_iter();
    let posted: BTreeSet<_> = posted
        .map(|it| (it.url, it.body["id"].as_str().unwrap().to_owned()))
        .collect();
    assert_eq!(posted, expected, "the channels do not have what was sent");
}
