//! What must have been said about senders that went silent.

use std::collections::BTreeMap;

use detect::watched_senders;
use serde_json::json;
use siem_contracts::interfaces::Kv;
use siem_contracts::{ExpectedSender, Signal, kv_keys};

use crate::World;

/// The clock moves on by half an hour at each step of the test, on average.
const SILENT_AFTER_MINUTES: u32 = 90;

/// All logs are about the machine `host`. Nothing ever arrives from `lost`.
pub async fn expect_senders(kv: &dyn Kv) {
    for (machine, is_retired) in [
        (None, false),
        (Some("host"), false),
        (Some("lost"), false),
        (Some("retired"), true),
    ] {
        let mut sender = json!({
            "schema_version": 1, "source_id": "syslog",
            "silent_after_minutes": SILENT_AFTER_MINUTES,
            "expected_since": "2026-01-15T10:00:00.000Z", "is_retired": is_retired,
        });
        if let Some(machine) = machine {
            sender["entity"] = json!({ "type": "hostname", "value": machine });
        }
        let value = sender.to_string();
        let sender: ExpectedSender = serde_json::from_value(sender).unwrap();
        let key = kv_keys::expected_sender(&sender.source_id, sender.entity.as_ref());
        kv.put_if_absent(&key, &value, None).await.unwrap();
    }
}

pub async fn check_silences(world: &World) {
    let mut silences: BTreeMap<String, Vec<Signal>> = BTreeMap::new();
    for signal in world.journal.signals.all() {
        if *signal.rule_id == *"nothing_arrives" {
            let name = signal.entities[0].value.to_string();
            silences.entry(name).or_default().push(signal);
        }
    }
    assert!(!silences.contains_key("retired"));
    assert_eq!(silences["lost"].len(), 1, "one silence is a stream");
    for (name, signals) in &mut silences {
        signals.sort_by_key(|signal| signal.window.start.clone());
        for pair in signals.windows(2) {
            let is_later = pair[0].window.end < pair[1].window.start;
            assert!(is_later, "{name} was told of one silence twice: {pair:?}");
        }
    }
    for watched in watched_senders(&*world.kv).await.unwrap() {
        if let Some(silence) = watched.silence {
            assert!(silence.is_told, "nobody heard of {:?}", watched.sender);
        }
    }
}
