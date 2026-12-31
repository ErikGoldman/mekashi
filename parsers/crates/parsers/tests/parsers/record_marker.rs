//! Which records of a raw file are noted as finished, with the proved program `record_marker`.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use async_trait::async_trait;
use parsers::{RecordMarker, UnreadableRecord, give_up};
use siem_contracts::decisions::{
    DecisionProgram, MarkDecision, MarkFacts, ProgramFailure, RecordMarking,
};
use siem_contracts::interfaces::{BlobStore, Kv, Queue};
use siem_contracts::settings::find_with_version;
use siem_contracts::testing::{FaultTiming, test_editor};
use siem_contracts::{ErrorKind, RawObjectRef, RawObjectStatus, SystemClock, Timestamp, kv_keys};

use crate::stores::{Stores, record};

const GOOD: &[u8] = b"<38>1 2026-01-15T12:00:00Z web sshd 1 - - hello";
const BAD: &[u8] = b"no syslog at all";

struct Marking {
    stores: Stores,
    raw_object: RawObjectRef,
}

impl Marking {
    /// Has one record that the starter parser can read, and one that it cannot.
    async fn new() -> Self {
        let stores = Stores::new().await;
        parsers::install_starter_parsers(&*stores.kv).await.unwrap();
        let records = vec![record("syslog", "good", GOOD), record("syslog", "bad", BAD)];
        let raw_object = stores.announce("syslog", records).await;
        Self { stores, raw_object }
    }

    async fn status(&self) -> (RawObjectStatus, String) {
        let key = kv_keys::raw_object_status(&self.raw_object.source_id, &self.raw_object.path);
        let found = find_with_version(&*self.stores.kv, &key).await;
        found.unwrap().expect("the status is there")
    }

    /// The states and the number of the parser.
    async fn note(&self) -> (String, u64) {
        let (status, _) = self.status().await;
        (status.record_states.to_string(), status.promotion_seq)
    }

    async fn change(&self, change: impl FnOnce(&mut RawObjectStatus)) {
        let (mut status, version) = self.status().await;
        change(&mut status);
        let key = kv_keys::raw_object_status(&self.raw_object.source_id, &self.raw_object.path);
        let value = serde_json::to_string(&status).unwrap();
        let written = self.stores.kv.compare_and_set(&key, &version, &value, None);
        written.await.unwrap();
    }

    /// The person saw what this parser made of the file.
    async fn give_up(&self, record_index: usize, promotion_seq: u64) -> Result<(), ErrorKind> {
        let record = UnreadableRecord {
            source_id: self.raw_object.source_id.clone(),
            path: self.raw_object.path.clone(),
            record_index,
            promotion_seq,
        };
        let given_up = give_up(&test_editor(&*self.stores.kv, &SystemClock), &record).await;
        given_up.map_err(|error| error.kind)
    }

    async fn parse_again(&self) {
        let message = serde_json::to_string(&self.raw_object).unwrap();
        self.stores.announced.send(&message).await.unwrap();
        self.stores.run_worker().await;
    }

    /// Storage hands on what it got from the parser, once it is in the table.
    async fn mark_stored(&self) {
        self.mark_stored_with(&self.stores.worker.marker).await;
    }

    async fn mark_stored_with(&self, marker: &RecordMarker) {
        for _ in 0..10 {
            self.stores.parsed.deliver(marker, 1).await.unwrap();
        }
        assert_eq!(self.stores.parsed.waiting(), 0);
    }
}

#[tokio::test]
async fn a_record_is_parsed_only_once_its_events_are_stored() {
    let marking = Marking::new().await;
    assert_eq!(marking.note().await, ("ww".into(), 0));
    marking.stores.run_worker().await;
    assert_eq!(marking.note().await, ("ww".into(), 1));
    marking.mark_stored().await;
    assert_eq!(marking.note().await, ("pw".into(), 1));
}

/// Otherwise the file could be deleted, and then the newer parser removes the events.
#[tokio::test]
async fn all_records_wait_again_while_a_newer_parser_is_on_its_way() {
    let marking = Marking::new().await;
    marking.stores.run_worker().await;
    marking.mark_stored().await;
    marking.stores.set_parser("syslog", 2, "[]").await;
    marking.parse_again().await;
    assert_eq!(marking.note().await, ("ww".into(), 2));
    marking.mark_stored().await;
    assert_eq!(marking.note().await, ("ww".into(), 2));
}

#[tokio::test]
async fn a_late_result_of_an_older_parser_changes_nothing() {
    let marking = Marking::new().await;
    marking.stores.run_worker().await;
    marking
        .change(|status| {
            status.promotion_seq = 2;
            status.record_states = "wp".parse().unwrap();
        })
        .await;
    marking.mark_stored().await;
    assert_eq!(marking.note().await, ("wp".into(), 2));
}

#[tokio::test]
async fn a_discarded_record_stays_discarded() {
    let marking = Marking::new().await;
    marking
        .change(|status| status.record_states = "wd".parse().unwrap())
        .await;
    marking.stores.run_worker().await;
    marking.mark_stored().await;
    assert_eq!(marking.note().await, ("pd".into(), 1));
}

#[tokio::test]
async fn a_person_can_give_up_a_log_that_no_parser_can_read() {
    let marking = Marking::new().await;
    marking.stores.run_worker().await;
    marking.mark_stored().await;
    assert_eq!(marking.give_up(1, 1).await, Ok(()));
    assert_eq!(marking.note().await, ("pd".into(), 1));
    marking.stores.set_parser("syslog", 2, "[]").await;
    marking.parse_again().await;
    marking.mark_stored().await;
    assert_eq!(marking.note().await, ("wd".into(), 2));
}

#[tokio::test]
async fn only_what_the_person_saw_can_be_given_up() {
    let marking = Marking::new().await;
    marking.stores.run_worker().await;
    marking.mark_stored().await;
    assert_eq!(marking.give_up(0, 1).await, Err(ErrorKind::Conflict));
    assert_eq!(marking.give_up(2, 1).await, Err(ErrorKind::NotFound));
    assert_eq!(marking.note().await, ("pw".into(), 1));

    marking.stores.set_parser("syslog", 2, "[]").await;
    marking.parse_again().await;
    assert_eq!(marking.give_up(1, 1).await, Err(ErrorKind::Conflict));
    marking
        .change(|status| status.deletion_started = true)
        .await;
    assert_eq!(marking.give_up(1, 2).await, Err(ErrorKind::Conflict));
    assert_eq!(marking.note().await, ("ww".into(), 2));
}

#[tokio::test]
async fn nothing_is_handed_on_once_the_deletion_started() {
    let marking = Marking::new().await;
    marking
        .change(|status| status.deletion_started = true)
        .await;
    let stores = &marking.stores;
    stores.announced.deliver(&stores.worker, 1).await.unwrap();
    assert_eq!(stores.announced.waiting(), 1);
    assert_eq!(stores.parsed.waiting(), 0);
}

/// The sweeper can remove the status after the parser has loaded the file.
#[tokio::test]
async fn nothing_is_handed_on_without_a_status() {
    let marking = Marking::new().await;
    let stores = &marking.stores;
    let (status, version) = marking.status().await;
    let key = kv_keys::raw_object_status(&marking.raw_object.source_id, &marking.raw_object.path);
    let value = serde_json::to_string(&status).unwrap();
    let long_ago = Timestamp::try_from("2020-01-01T00:00:00.000Z").unwrap();
    let removed = stores
        .kv
        .compare_and_set(&key, &version, &value, Some(&long_ago));
    removed.await.unwrap();
    stores.announced.deliver(&stores.worker, 1).await.unwrap();
    assert_eq!(stores.announced.waiting(), 1);
    assert_eq!(stores.parsed.waiting(), 0);
}

/// Changes the status while V32 decides about the old one, as another process can.
struct SomebodyDiscards {
    marking: Arc<Marking>,
    program: Arc<dyn DecisionProgram<RecordMarking>>,
    is_done: AtomicBool,
}

#[async_trait]
impl DecisionProgram<RecordMarking> for SomebodyDiscards {
    async fn ask(&self, facts: &MarkFacts) -> Result<MarkDecision, ProgramFailure> {
        if !self.is_done.swap(true, Ordering::Relaxed) {
            let discard = |status: &mut RawObjectStatus| {
                status.record_states = "wd".parse().unwrap();
            };
            self.marking.change(discard).await;
        }
        self.program.ask(facts).await
    }
}

#[tokio::test]
async fn a_change_at_the_same_time_is_not_overwritten() {
    let marking = Arc::new(Marking::new().await);
    marking.stores.run_worker().await;
    let marker = &marking.stores.worker.marker;
    let disturbed = RecordMarker {
        kv: marker.kv.clone(),
        program: Arc::new(SomebodyDiscards {
            marking: marking.clone(),
            program: marker.program.clone(),
            is_done: AtomicBool::new(false),
        }),
    };
    marking.mark_stored_with(&disturbed).await;
    assert_eq!(marking.note().await, ("pd".into(), 1));
}

/// Nobody can read the file any more, so a person may look at the message.
#[tokio::test]
async fn a_message_about_a_deleted_file_is_a_dead_letter() {
    let marking = Marking::new().await;
    let stores = &marking.stores;
    stores.blobs.delete(&marking.raw_object.path).await.unwrap();
    stores.run_worker().await;
    assert_eq!(stores.announced.dead_letters().len(), 1);
}

#[tokio::test]
async fn a_stored_result_is_finished_if_the_file_is_deleted() {
    let marking = Marking::new().await;
    marking.stores.run_worker().await;
    marking
        .change(|status| status.deletion_started = true)
        .await;
    marking.mark_stored().await;
    assert_eq!(marking.note().await, ("ww".into(), 1));
    assert_eq!(marking.stores.parsed.dead_letters(), []);
}

#[tokio::test]
async fn a_result_about_other_records_is_a_dead_letter() {
    let marking = Marking::new().await;
    marking.stores.run_worker().await;
    marking
        .change(|status| status.record_states = "www".parse().unwrap())
        .await;
    marking.mark_stored().await;
    assert_eq!(marking.note().await, ("www".into(), 1));
    assert_eq!(marking.stores.parsed.dead_letters().len(), 1);
}

#[tokio::test]
async fn a_failed_write_is_tried_again() {
    for timing in [FaultTiming::Before, FaultTiming::After] {
        let marking = Marking::new().await;
        marking.stores.run_worker().await;
        let faults = &marking.stores.kv.faults;
        faults.fail_next("kv.compare_and_set", ErrorKind::Retryable, timing);
        marking.mark_stored().await;
        assert_eq!(marking.note().await, ("pw".into(), 1), "{timing:?}");
    }
}
