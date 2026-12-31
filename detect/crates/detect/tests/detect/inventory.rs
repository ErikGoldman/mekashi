//! Who is watched after a list of machines was imported.

use std::sync::Arc;

use detect::{ImportError, ImportReport, InventoryList, import_inventory, watch, watched_senders};
use serde_json::json;
use siem_contracts::testing::{ManualClock, MemoryKv, test_editor};
use siem_contracts::{ExpectedSender, setting_changes};

struct World {
    clock: Arc<ManualClock>,
    kv: MemoryKv,
}

fn list(machines: &str, minutes: u32) -> InventoryList {
    let list = json!({
        "source_id": "syslog", "silent_after_minutes": minutes, "machines": machines,
    });
    serde_json::from_value(list).unwrap()
}

impl World {
    fn new() -> Self {
        let start = "2026-01-15T12:00:00.000Z".parse().unwrap();
        let clock = Arc::new(ManualClock::starting_at(&start));
        let kv = MemoryKv::new(clock.clone());
        Self { clock, kv }
    }

    /// An hour after whatever was before.
    async fn import(&self, machines: &str, minutes: u32) -> Result<ImportReport, ImportError> {
        self.clock.advance_ms(60 * 60 * 1000);
        let editor = test_editor(&self.kv, &*self.clock);
        import_inventory(&editor, &list(machines, minutes)).await
    }

    async fn retire(&self, machine: &str) {
        let request = json!({
            "source_id": "syslog", "hostname": machine, "silent_after_minutes": 5, "is_retired": true,
        });
        let editor = test_editor(&self.kv, &*self.clock);
        watch(&editor, serde_json::from_value(request).unwrap())
            .await
            .unwrap();
    }

    /// The name, the limit, since when, and whether it is retired.
    async fn watched(&self) -> Vec<(String, u64, String, bool)> {
        let watched = watched_senders(&self.kv).await.unwrap().into_iter();
        let shown = watched.map(|it| {
            let ExpectedSender {
                entity,
                silent_after_minutes,
                expected_since,
                is_retired,
                ..
            } = it.sender;
            let hour = expected_since.as_str()[11..13].to_owned();
            (
                entity.unwrap().value.to_string(),
                silent_after_minutes.into(),
                hour,
                is_retired,
            )
        });
        shown.collect()
    }
}

fn row(name: &str, minutes: u64, hour: &str) -> (String, u64, String, bool) {
    (name.to_owned(), minutes, hour.to_owned(), false)
}

#[tokio::test]
async fn a_list_that_comes_again_hides_no_silence() {
    let world = World::new();
    let first = world
        .import("# servers\r\nWeb-1\r\n\r\n web-2 \r\nweb-1", 60)
        .await
        .unwrap();
    assert_eq!((first.new, first.changed, first.unchanged), (2, 0, 0));
    let again = world.import("web-1\nweb-2\nweb-3", 60).await.unwrap();
    assert_eq!((again.new, again.changed, again.unchanged), (1, 0, 2));
    let stricter = world.import("web-1\nweb-2\nweb-3", 30).await.unwrap();
    assert_eq!(
        (stricter.new, stricter.changed, stricter.unchanged),
        (0, 3, 0)
    );
    let expected = [
        row("web-1", 30, "13"),
        row("web-2", 30, "13"),
        row("web-3", 30, "14"),
    ];
    assert_eq!(world.watched().await, expected);
    assert_eq!(setting_changes(&world.kv).await.unwrap().len(), 2 + 1 + 3);
}

#[tokio::test]
async fn a_machine_that_is_missing_is_named_and_still_watched() {
    let world = World::new();
    world.import("web-1\nweb-2\nweb-3", 60).await.unwrap();
    world.retire("WEB-3").await;
    let report = world.import("web-1", 60).await.unwrap();
    assert_eq!(report.not_in_the_list, ["web-2"]);
    assert_eq!(world.watched().await[1], row("web-2", 60, "13"));
    // Whoever is back counts as heard from now.
    assert_eq!(world.import("web-3", 60).await.unwrap().new, 1);
    assert_eq!(world.watched().await[2], row("web-3", 60, "15"));
}

#[tokio::test]
async fn a_list_with_something_else_in_it_changes_nothing() {
    let world = World::new();
    let too_many: String = (0..=5_000)
        .map(|number| format!("web-{number}\n"))
        .collect();
    let too_long = "x".repeat(254);
    for bad in [
        "web-1\nweb-2,Berlin",
        "web-1\nmy server",
        "# nothing\n",
        &too_many,
        &too_long,
    ] {
        world.import(bad, 60).await.unwrap_err();
    }
    let error = world.import("web-1\nweb-2,Berlin", 60).await.unwrap_err();
    assert_eq!(
        error.to_string(),
        "Line 2 is not the name of a machine: web-2,Berlin"
    );
    assert_eq!(world.watched().await, []);
}
