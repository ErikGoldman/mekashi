use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;

use siem_contracts::Timestamp;
use siem_contracts::testing::{ManualClock, MemoryKv};
use siem_contracts::waiting_list::WaitingList;

fn kv() -> MemoryKv {
    let start = Timestamp::try_from("2026-01-15T00:00:00.000Z").unwrap();
    MemoryKv::new(Arc::new(ManualClock::starting_at(&start)))
}

fn list(kv: &MemoryKv) -> WaitingList<'_> {
    WaitingList {
        kv,
        partition: "test",
    }
}

async fn ask(kv: &MemoryKv, change: u32) {
    let merge = |before: Option<Vec<u32>>| [before.unwrap_or_default(), vec![change]].concat();
    list(kv).ask("thing", 0, merge).await.unwrap();
}

/// As another process would, while this thread is busy.
fn ask_elsewhere(kv: &MemoryKv, change: u32) {
    let runtime = || {
        tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap()
    };
    thread::scope(|scope| {
        scope.spawn(|| runtime().block_on(ask(kv, change)));
    });
}

/// Settles the first change only, while the second one arrives.
async fn settle_first(kv: &MemoryKv) {
    let is_asked = AtomicBool::new(false);
    let rest = |mut changes: Vec<u32>| {
        if !is_asked.swap(true, Ordering::Relaxed) {
            ask_elsewhere(kv, 2);
        }
        changes.retain(|change| *change != 1);
        (!changes.is_empty()).then_some(changes)
    };
    list(kv).settle("thing", rest).await.unwrap();
}

#[tokio::test]
async fn a_change_that_arrives_while_the_last_one_is_settled_still_waits() {
    let kv = kv();
    ask(&kv, 1).await;
    settle_first(&kv).await;
    let left = list(&kv).find::<Vec<u32>>("thing").await.unwrap();
    assert_eq!(left.unwrap().about, [2]);
}

#[tokio::test]
async fn a_change_that_arrives_while_a_part_is_settled_is_kept() {
    let kv = kv();
    ask(&kv, 1).await;
    ask(&kv, 3).await;
    settle_first(&kv).await;
    let left = list(&kv).find::<Vec<u32>>("thing").await.unwrap();
    assert_eq!(left.unwrap().about, [3, 2]);
}

#[tokio::test]
async fn nothing_waits_once_everything_is_settled() {
    let kv = kv();
    ask(&kv, 1).await;
    list(&kv).settle("thing", |_: Vec<u32>| None).await.unwrap();
    assert!(list(&kv).find::<Vec<u32>>("thing").await.unwrap().is_none());
}
