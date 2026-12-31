//! Runs the finished alerter, with everything outside in memory.

use std::sync::Arc;
use std::time::Duration;

use console::{AlertSender, ChannelError, channels, save_channel, who_has};
use decision_programs::{ProgramClient, built_programs};
use serde_json::{Value, json};
use siem_contracts::interfaces::{Kv, Queue};
use siem_contracts::testing::{
    FaultTiming, ManualClock, MemoryKv, MemoryQueue, MemorySecrets, MemoryWebhooks, test_editor,
};
use siem_contracts::{Alert, AlertChannel, ErrorKind, kv_keys};

const SENT_TWENTY_TIMES: usize = 20;

struct World {
    clock: Arc<ManualClock>,
    kv: Arc<MemoryKv>,
    secrets: Arc<MemorySecrets>,
    webhooks: Arc<MemoryWebhooks>,
    alerts: Arc<MemoryQueue>,
}

impl World {
    async fn with_channels(names: &[&str]) -> Self {
        let start = "2026-01-15T10:00:00.000Z".parse().unwrap();
        let clock = Arc::new(ManualClock::starting_at(&start));
        let world = Self {
            kv: Arc::new(MemoryKv::new(clock.clone())),
            secrets: Arc::default(),
            webhooks: Arc::default(),
            alerts: Arc::default(),
            clock,
        };
        for name in names {
            world.secrets.insert(&format!("{name}-url"), name);
            let channel = channel(name, json!({ "id": "{{alert_id}}" }));
            save_channel(&test_editor(&*world.kv, &*world.clock), &channel)
                .await
                .unwrap();
        }
        world
    }

    fn sender(&self) -> AlertSender {
        let limit = Duration::from_secs(20);
        AlertSender {
            kv: self.kv.clone(),
            secrets: self.secrets.clone(),
            webhooks: self.webhooks.clone(),
            clock: self.clock.clone(),
            program: Arc::new(ProgramClient::of_stage(&built_programs(), limit)),
        }
    }

    async fn alert(&self, alert: &Alert) {
        let message = serde_json::to_string(alert).unwrap();
        self.alerts.send(&message).await.unwrap();
    }

    async fn deliver(&self) {
        self.alerts.deliver(&self.sender(), 10).await.unwrap();
    }

    /// The address and the alert ID of each post.
    fn posted(&self) -> Vec<(String, String)> {
        let posted = self.webhooks.posted().into_iter();
        let posted = posted.map(|it| (it.url, it.body["id"].as_str().unwrap().to_owned()));
        posted.collect()
    }
}

fn channel(name: &str, payload: Value) -> AlertChannel {
    let channel = json!({
        "schema_version": 1, "channel_id": name, "name": name, "enabled": true,
        "url_ref": format!("{name}-url"), "payload": payload,
    });
    serde_json::from_value(channel).unwrap()
}

fn alert(id: &str) -> Alert {
    let alert = json!({
        "schema_version": 1, "trace_id": "0".repeat(32), "alert_id": id, "kind": "mandatory_alert",
        "severity": "high", "title": "Root logged in", "body": "root@example.com logged in",
        "created_at": "2026-01-15T10:00:00.000Z",
    });
    serde_json::from_value(alert).unwrap()
}

fn pairs(expected: &[(&str, &str)]) -> Vec<(String, String)> {
    let owned = |&(a, b): &(&str, &str)| (a.to_owned(), b.to_owned());
    expected.iter().map(owned).collect()
}

#[tokio::test]
async fn every_enabled_channel_gets_every_alert_once() {
    let world = World::with_channels(&["a", "b", "c"]).await;
    let mut silent = channel("b", json!({}));
    silent.enabled = false;
    save_channel(&test_editor(&*world.kv, &*world.clock), &silent)
        .await
        .unwrap();
    world.alert(&alert("1")).await;
    world.alert(&alert("2")).await;
    world.alert(&alert("1")).await;
    world.deliver().await;
    assert_eq!(world.alerts.waiting(), 0);
    let expected = pairs(&[("a", "1"), ("c", "1"), ("a", "2"), ("c", "2")]);
    assert_eq!(world.posted(), expected);
}

#[tokio::test]
async fn a_channel_that_fails_repeats_nothing_for_the_others() {
    let world = World::with_channels(&["a", "b"]).await;
    let (kind, timing) = (ErrorKind::Permanent, FaultTiming::Before);
    world
        .webhooks
        .faults
        .fail_next("webhooks.post", kind, timing);
    world.alert(&alert("1")).await;
    world.deliver().await;
    assert_eq!(world.posted(), pairs(&[("b", "1")]));
    assert_eq!(world.alerts.waiting(), 1);
    let all = channels(&*world.kv).await.unwrap();
    let id = "1".parse().unwrap();
    assert_eq!(who_has(&*world.kv, &id, &all).await.unwrap(), [false, true]);

    world.deliver().await;
    assert_eq!(world.posted(), pairs(&[("b", "1"), ("a", "1")]));
    assert_eq!(world.alerts.waiting(), 0);
}

#[tokio::test]
async fn a_post_without_a_receipt_is_repeated_with_the_same_id() {
    let world = World::with_channels(&["a"]).await;
    let (kind, timing) = (ErrorKind::Retryable, FaultTiming::Before);
    world.kv.faults.fail_next("kv.put_if_absent", kind, timing);
    world.alert(&alert("1")).await;
    world.deliver().await;
    assert_eq!(world.alerts.waiting(), 1);
    world.deliver().await;
    assert_eq!(world.posted(), pairs(&[("a", "1"), ("a", "1")]));
    assert_eq!(world.alerts.waiting(), 0);
}

#[tokio::test]
async fn an_alert_that_nobody_can_get_is_kept_for_a_person() {
    let world = World::with_channels(&[]).await;
    world.alert(&alert("1")).await;
    for _ in 0..SENT_TWENTY_TIMES {
        assert_eq!(world.alerts.dead_letters(), []);
        world.deliver().await;
    }
    assert_eq!(world.alerts.dead_letters().len(), 1);
}

#[tokio::test]
async fn a_message_that_is_no_alert_holds_nothing_back() {
    let world = World::with_channels(&["a"]).await;
    world.alerts.send("{}").await.unwrap();
    world.alert(&alert("1")).await;
    world.deliver().await;
    assert_eq!(world.posted(), pairs(&[("a", "1")]));
    assert_eq!(world.alerts.dead_letters().len(), 1);
    assert_eq!(world.alerts.waiting(), 0);
}

#[tokio::test]
async fn a_receipt_outlives_every_message_and_then_goes() {
    let world = World::with_channels(&["a"]).await;
    let has_alert = async || {
        let all = channels(&*world.kv).await.unwrap();
        let id = "1".parse().unwrap();
        who_has(&*world.kv, &id, &all).await.unwrap()
    };
    world.alert(&alert("1")).await;
    world.deliver().await;
    let day_ms = 24 * 60 * 60 * 1000;
    world.clock.advance_ms(29 * day_ms);
    assert_eq!(has_alert().await, [true]);
    world.clock.advance_ms(day_ms);
    assert_eq!(has_alert().await, [false]);
}

/// The text of an alert can come from an attacker.
#[tokio::test]
async fn an_alert_changes_only_the_text_of_a_payload() {
    let world = World::with_channels(&[]).await;
    let payload = json!({
        "text": "[{{severity}}] {{title}}\n{{body}}{{link}}", "number": 2, "nothing": null,
        "{{title}}": [true, { "at": "{{created_at}}", "kind": "{{kind}} }}" }],
    });
    let mut channel = channel("a", payload);
    channel.authorization_ref = Some("token".parse().unwrap());
    world.secrets.insert("a-url", "https://example.com");
    world.secrets.insert("token", "Bearer x");
    save_channel(&test_editor(&*world.kv, &*world.clock), &channel)
        .await
        .unwrap();
    let mut alert = alert("1");
    alert.title = r#"", "x": "{{body}}"#.parse().unwrap();
    world.alert(&alert).await;
    world.deliver().await;
    let [posted] = &world.webhooks.posted()[..] else {
        panic!("one post");
    };
    assert_eq!(posted.url, "https://example.com");
    assert_eq!(posted.authorization.as_deref(), Some("Bearer x"));
    let text = "[high] \", \"x\": \"{{body}}\nroot@example.com logged in";
    let expected = json!({
        "text": text, "number": 2, "nothing": null,
        "{{title}}": [true, { "at": "2026-01-15T10:00:00.000Z", "kind": "mandatory_alert }}" }],
    });
    assert_eq!(posted.body, expected);
}

#[tokio::test]
async fn an_unknown_placeholder_is_refused() {
    let world = World::with_channels(&[]).await;
    for (text, name) in [
        ("{{titel}}", "{{titel}}"),
        ("{{title}} {{ title }}", "{{ title }}"),
        ("a {{title", "{{title"),
        ("{{}}", "{{}}"),
    ] {
        let channel = channel("a", json!({ "nested": [{ "text": text }] }));
        let error = save_channel(&test_editor(&*world.kv, &*world.clock), &channel)
            .await
            .unwrap_err();
        assert!(matches!(error, ChannelError::Placeholder(_)));
        assert!(error.to_string().ends_with(&format!(": {name}")), "{error}");
    }
    let page = world.kv.query(kv_keys::ALERT_CHANNELS, "", None, 10).await;
    assert_eq!(page.unwrap().records, []);
}

#[tokio::test]
async fn a_person_can_try_a_channel() {
    let world = World::with_channels(&["a", "b"]).await;
    let sender = world.sender();
    sender.try_channel(&"b".parse().unwrap()).await.unwrap();
    let [(url, id)] = &world.posted()[..] else {
        panic!("one post");
    };
    assert_eq!(url, "b");
    assert!(id.starts_with("test-"));
    let missing = sender.try_channel(&"c".parse().unwrap()).await;
    assert!(missing.is_err());
}
