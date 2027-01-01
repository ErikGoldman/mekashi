use std::sync::Arc;

use serde_json::{Map, Value, json};
use siem_contracts::interfaces::KvKey;
use siem_contracts::own_logs::{OwnLog, OwnSource, UNSENT_LOGS};
use siem_contracts::settings::{all_records, find_record};
use siem_contracts::testing::{FaultTiming, Faulty, ManualClock, MemoryKv};
use siem_contracts::{
    ErrorKind, Result, SettingChange, SettingEditor, SettingName, setting_changes,
};

struct World {
    kv: Faulty<MemoryKv>,
    clock: Arc<ManualClock>,
}

impl World {
    fn new() -> Self {
        let clock = Arc::new(ManualClock::starting_at(
            &"2026-01-15T10:00:00.000Z".parse().unwrap(),
        ));
        let kv = Faulty::new(Arc::new(MemoryKv::new(clock.clone())));
        Self { kv, clock }
    }

    fn editor(&self) -> SettingEditor<'_> {
        self.clock.advance_ms(1_000);
        SettingEditor {
            kv: &self.kv,
            clock: &*self.clock,
            user: "alice".parse().unwrap(),
            trace_id: "0".repeat(32).parse().unwrap(),
        }
    }

    async fn save(&self, setting: Value) -> Result<()> {
        let editor = self.editor();
        editor.save(SettingName::Budget, &key(), &setting).await
    }

    async fn remove(&self) -> Result<()> {
        let editor = self.editor();
        editor.remove(SettingName::Budget, &key()).await
    }

    async fn setting(&self) -> Option<Value> {
        find_record(&self.kv, &key()).await.unwrap()
    }

    /// The old and the new value of each change.
    async fn changes(&self) -> Vec<(Value, Value)> {
        let changes = setting_changes(&self.kv).await.unwrap();
        let values = |it: SettingChange| (it.old_value.into(), it.new_value.into());
        changes.into_iter().map(values).collect()
    }

    /// What the audit log gets.
    async fn logs(&self) -> Vec<Value> {
        let logs: Vec<OwnLog> = all_records(&self.kv, UNSENT_LOGS).await.unwrap();
        let body = |log: &OwnLog| serde_json::from_slice(&log.body()).unwrap();
        assert!(logs.iter().all(|it| it.source_id == OwnSource::Audit.id()));
        logs.iter().map(body).collect()
    }
}

fn key() -> KvKey {
    KvKey {
        partition: "budget".into(),
        sort: "total".into(),
    }
}

fn nothing() -> Value {
    Map::new().into()
}

#[tokio::test]
async fn every_change_is_noted_with_the_value_before_it() {
    let world = World::new();
    let (first, second) = (json!({ "limit": 1 }), json!({ "limit": 2 }));
    world.save(first.clone()).await.unwrap();
    world.save(second.clone()).await.unwrap();
    assert_eq!(world.setting().await, Some(second.clone()));
    world.remove().await.unwrap();
    assert_eq!(world.setting().await, None);
    world.remove().await.unwrap();
    world.save(first.clone()).await.unwrap();
    assert_eq!(world.setting().await, Some(first.clone()));
    let expected = [
        (nothing(), first.clone()),
        (first.clone(), second.clone()),
        (second, nothing()),
        (nothing(), first),
    ];
    assert_eq!(world.changes().await, expected);
    let changes = setting_changes(&world.kv).await.unwrap();
    assert_eq!(*changes[1].changed_by, *"alice");
    assert_eq!(changes[1].changed_at.as_str(), "2026-01-15T10:00:02.000Z");
}

#[tokio::test]
async fn a_change_that_cannot_be_noted_does_not_happen() {
    let world = World::new();
    let faults = &world.kv.faults;
    faults.fail_next(
        "kv.put_if_absent",
        ErrorKind::Retryable,
        FaultTiming::Before,
    );
    world.save(json!({ "limit": 1 })).await.unwrap_err();
    assert_eq!(world.setting().await, None);
    assert_eq!(world.changes().await, []);
}

#[tokio::test]
async fn a_change_that_lost_against_another_is_not_noted() {
    let world = World::new();
    let first = json!({ "limit": 1 });
    world.save(first.clone()).await.unwrap();
    let faults = &world.kv.faults;
    faults.fail_next(
        "kv.compare_and_set",
        ErrorKind::Conflict,
        FaultTiming::Before,
    );
    let error = world.save(json!({ "limit": 2 })).await.unwrap_err();
    assert_eq!(error.kind, ErrorKind::Conflict);
    assert_eq!(world.changes().await, [(nothing(), first)]);
    assert_eq!(world.logs().await.len(), 1);
}

/// The database may have saved the setting although it reported an error.
#[tokio::test]
async fn a_change_that_may_have_happened_stays_noted() {
    for (timing, happened) in [(FaultTiming::Before, false), (FaultTiming::After, true)] {
        let world = World::new();
        let (first, second) = (json!({ "limit": 1 }), json!({ "limit": 2 }));
        world.save(first.clone()).await.unwrap();
        let faults = &world.kv.faults;
        faults.fail_next("kv.compare_and_set", ErrorKind::Retryable, timing);
        world.save(second.clone()).await.unwrap_err();
        let now = if happened { &second } else { &first };
        assert_eq!(world.setting().await.as_ref(), Some(now));
        assert_eq!(world.changes().await.last(), Some(&(first, second)));
    }
}

#[tokio::test]
async fn every_change_is_in_the_audit_log() {
    let world = World::new();
    world.save(json!({ "limit": 1 })).await.unwrap();
    world.save(json!({ "limit": 2 })).await.unwrap();
    world.remove().await.unwrap();
    let logs = world.logs().await;
    let actions: Vec<_> = logs.iter().map(|log| &log["action"]).collect();
    assert_eq!(actions, ["create", "update", "delete"]);
    let expected = json!({
        "kind": "setting_change",
        "time": "2026-01-15T10:00:02.000Z",
        "user": "alice",
        "what": "budget",
        "action": "update",
        "old_value": { "limit": 1 },
        "new_value": { "limit": 2 },
    });
    assert_eq!(logs[1], expected);
}
