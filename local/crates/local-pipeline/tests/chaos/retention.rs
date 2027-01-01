//! Which raw files are deleted while everything else goes on, and what is noted about their records.

use std::collections::{HashMap, HashSet};

use fastrand::Rng;
use parsers::{UnreadableRecord, give_up};
use siem_contracts::decisions::RecordState;
use siem_contracts::interfaces::{BlobStore, Clock, Kv};
use siem_contracts::settings::find_record;
use siem_contracts::table_parts::TablePart;
use siem_contracts::testing::test_editor;
use siem_contracts::{Event, Id, RawObjectRef, RawObjectStatus, TableName, kv_keys};

use crate::World;
use crate::journal::RawFile;

/// V32 and V2 promise that the table has every log of a deleted file, and that nothing is noted as parsed
/// that is not in the table. Here everything has come to an end, so the notes say exactly what the table has,
/// and which logs a person gave up.
pub async fn check_retention(world: &World, events: &[Event]) {
    let mut stored: HashMap<&Id, HashSet<&str>> = HashMap::new();
    for event in events {
        let record_ids = stored.entry(&event.raw_object_id).or_default();
        record_ids.insert(&event.record_id);
    }
    for file in world.journal.raw_files.all() {
        let path = &file.reference.path;
        let has_events = |record_id: &String| {
            let record_ids = stored.get(&file.reference.raw_object_id);
            record_ids.is_some_and(|it| it.contains(record_id.as_str()))
        };
        let may_be_given_up = |index| world.journal.raw_files.may_be_given_up(path, index);
        let was_deleted = world.journal.raw_files.was_ever_deleted(path);
        // A late message brought it back, and Ingest then stopped before it told anybody. Its events are from before the deletion.
        let is_forgotten = was_deleted && !file.is_deleted && !file.is_announced;
        let is_there = world.blobs.get(path).await.is_ok();
        assert_eq!(is_there, !file.is_deleted, "{path:?}");
        let status = status_of(world, &file).await;
        let noted = status.map_or_else(Vec::new, |status| status.record_states.states());
        for (index, record_id) in file.record_ids.iter().enumerate() {
            let is_right = match noted.get(index) {
                None => was_deleted && (has_events(record_id) || may_be_given_up(index)),
                Some(RecordState::Discarded) => may_be_given_up(index),
                Some(RecordState::Parsed) => has_events(record_id),
                Some(RecordState::Pending) => !has_events(record_id) || is_forgotten,
            };
            assert!(is_right, "{path:?} {index}: {noted:?}");
        }
    }
}

/// Looks for a log that a parser could not read. Nobody tries again if it fails, because the page would show the error.
pub async fn give_up_a_log(kv: &dyn Kv, world: &World) {
    let mut random = Rng::with_seed(world.clock.now().unix_ms().unwrap().unsigned_abs());
    // Each parser reads all of syslog.
    let mut files = world.journal.raw_files.all();
    files.retain(|file| !file.is_deleted && *file.reference.source_id != *"syslog");
    let parser_that_failed = stored_failures(world);
    files.retain(|file| parser_that_failed.contains_key(&*file.reference.raw_object_id));
    let Some(file) = random.choice(&files) else {
        return;
    };
    let RawObjectRef {
        source_id, path, ..
    } = &file.reference;
    let key = kv_keys::raw_object_status(source_id, path);
    let Ok(Some(status)) = find_record::<RawObjectStatus>(kv, &key).await else {
        return;
    };
    // The page offers it only for a failure that it can show.
    if parser_that_failed[&*file.reference.raw_object_id] != status.promotion_seq {
        return;
    }
    let states = status.record_states.states();
    let first_waiting = states.iter().position(|it| *it == RecordState::Pending);
    let Some(record_index) = first_waiting else {
        return;
    };
    world.journal.raw_files.asked_to_give_up(path, record_index);
    let record = UnreadableRecord {
        source_id: source_id.clone(),
        path: path.clone(),
        record_index,
        promotion_seq: status.promotion_seq,
    };
    let _ = give_up(&test_editor(kv, &*world.clock), &record).await;
}

/// Which parser the failures of each raw object are from.
fn stored_failures(world: &World) -> HashMap<String, u64> {
    let parts = TablePart::all_of(TableName::ParseFailures).into_iter();
    let commits = parts.flat_map(|part| world.tables.history(part));
    let newest = commits.flat_map(|commit| commit.items).map(|item| {
        let raw_object_id = item["raw_object_id"].as_str().unwrap().to_owned();
        (raw_object_id, item["promotion_seq"].as_u64().unwrap())
    });
    newest.collect()
}

/// None if the file is deleted, and also if a late message brought it back while its status was not. `check_retention` makes
/// sure that the table has its logs then.
pub async fn status_of(world: &World, file: &RawFile) -> Option<RawObjectStatus> {
    let key = kv_keys::raw_object_status(&file.reference.source_id, &file.reference.path);
    find_record(&*world.kv, &key).await.unwrap()
}

/// A repeated message can come after the file is deleted. Then a person gets it, even if another message brings the file back
/// later.
pub fn check_unreadable_files(world: &World) -> HashSet<Id> {
    let given_up = world.queues.announced.dead_letters().into_iter();
    given_up
        .map(|message| {
            let reference: RawObjectRef = serde_json::from_str(&message.body).unwrap();
            let was_deleted = world.journal.raw_files.was_ever_deleted(&reference.path);
            assert!(was_deleted, "given up although it was there: {message:#?}");
            reference.raw_object_id
        })
        .collect()
}
