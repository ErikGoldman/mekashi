use std::collections::HashSet;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use decision_programs::ProgramClient;
use serde_json::json;
use siem_contracts::decisions::Batching;
use siem_contracts::interfaces::Clock;
use siem_contracts::interfaces::{BlobStore, Kv, Queue};
use siem_contracts::progress::{SourceProgress, progress_of};
use siem_contracts::settings::save_record;
use siem_contracts::table_parts::FIRST_PART;
use siem_contracts::testing::FaultTiming;
use siem_contracts::{ErrorKind, kv_keys, raw_object};

use crate::pipeline::Pipeline;

#[tokio::test]
async fn each_source_gets_its_own_raw_object() {
    let pipeline = Pipeline::new().await;
    for (source_id, body) in [("syslog", b"a"), ("cloudtrail", b"b"), ("syslog", b"c")] {
        pipeline.send_until_accepted(source_id, "key", body).await;
    }
    pipeline
        .accepted
        .deliver(&pipeline.batcher, 10)
        .await
        .unwrap();

    let mut counts: Vec<(String, u64)> = pipeline
        .announcements()
        .await
        .iter()
        .map(|reference| (reference.source_id.to_string(), reference.record_count))
        .collect();
    counts.sort();
    assert_eq!(counts, [("cloudtrail".into(), 1), ("syslog".into(), 2)]);
}

#[tokio::test]
async fn a_batch_that_is_delivered_again_writes_no_second_object() {
    let pipeline = Pipeline::new().await;
    pipeline.accepted.duplicate_next();
    pipeline.send_until_accepted("syslog", "key", b"a").await;
    pipeline.run_batcher(1).await;

    let references = pipeline.announcements().await;
    assert_eq!(references.len(), 2);
    assert_eq!(references[0], references[1]);
    let stored = pipeline.blobs.list("raw/", None, 10).await.unwrap();
    assert_eq!(stored.paths, [references[0].path.clone()]);
}

#[tokio::test]
async fn an_object_compressed_by_another_version_is_announced_as_it_is() {
    let pipeline = Pipeline::new().await;
    pipeline.accepted.duplicate_next();
    pipeline.send_until_accepted("syslog", "key", b"a").await;
    pipeline
        .accepted
        .deliver(&pipeline.batcher, 1)
        .await
        .unwrap();
    let first = pipeline.announcements().await.remove(0);
    let stored = pipeline.blobs.get(&first.path).await.unwrap();
    let framed = raw_object::decompress(&stored, &first.sha256).unwrap();
    let recompressed = zstd::encode_all(&framed[..], 19).unwrap();
    assert_ne!(recompressed, stored);
    pipeline.blobs.delete(&first.path).await.unwrap();
    pipeline
        .blobs
        .put_new(&first.path, &recompressed)
        .await
        .unwrap();

    pipeline.run_batcher(1).await;
    assert_eq!(pipeline.announced_records().await.len(), 1);
}

#[tokio::test]
async fn a_message_that_is_no_envelope_is_a_dead_letter_and_stops_nothing_else() {
    let pipeline = Pipeline::new().await;
    pipeline.accepted.send("not an envelope").await.unwrap();
    pipeline.send_until_accepted("syslog", "key", b"a").await;
    pipeline
        .accepted
        .deliver(&pipeline.batcher, 10)
        .await
        .unwrap();

    assert_eq!(pipeline.accepted.waiting(), 0);
    assert_eq!(pipeline.accepted.dead_letters().len(), 1);
    assert_eq!(pipeline.announced_records().await.len(), 1);
}

#[tokio::test]
async fn a_source_that_fails_does_not_hold_back_another() {
    let pipeline = Pipeline::new().await;
    pipeline
        .send_until_accepted("cloudtrail", "key", b"a")
        .await;
    pipeline.send_until_accepted("syslog", "key", b"b").await;
    pipeline
        .blobs
        .faults
        .fail_next("blob.put_new", ErrorKind::Retryable, FaultTiming::Before);
    pipeline
        .accepted
        .deliver(&pipeline.batcher, 10)
        .await
        .unwrap();

    assert_eq!(pipeline.accepted.waiting(), 1);
    assert_eq!(pipeline.announced_records().await[0].source_id, "syslog");
}

/// One program does not exist, and the other ends before it says anything.
#[tokio::test]
async fn a_batch_is_retried_when_its_program_is_down() {
    let pipeline = Pipeline::new().await;
    pipeline.send_until_accepted("syslog", "key", b"a").await;
    for path in ["/no/such/program", "/bin/true"] {
        let mut broken = pipeline.new_batcher();
        broken.program = Arc::new(ProgramClient::<Batching>::new(
            PathBuf::from(path),
            Duration::from_secs(10),
        ));
        pipeline.accepted.deliver(&broken, 10).await.unwrap();
        assert_eq!(pipeline.accepted.waiting(), 1);
        assert_eq!(pipeline.accepted.dead_letters(), []);
    }
    pipeline.run_batcher(10).await;
    assert!(!pipeline.announced_records().await.is_empty());
}

#[tokio::test]
async fn each_raw_object_is_counted_once_however_often_it_is_retried() {
    let pipeline = Pipeline::new().await;
    pipeline.accepted.duplicate_next();
    pipeline
        .send_until_accepted("syslog", "key", b"12345")
        .await;
    pipeline.run_batcher(1).await;

    let mut stats = pipeline.stats().await;
    assert_eq!(stats.len(), 2);
    stats.dedup();
    let [stat] = &stats[..] else {
        panic!("the retry has another identity: {stats:?}");
    };
    assert_eq!((stat.records_in, stat.records_out, stat.bytes), (1, 1, 5));
    assert_eq!(stat.window.start.as_str(), "2026-01-15T00:00:00.000Z");
    assert_eq!(stat.window.end.as_str(), "2026-01-15T00:00:00.001Z");
}

/// Otherwise the same events would be in two parts of the table.
#[tokio::test]
async fn a_raw_object_stays_in_its_part_when_others_open_between_two_tries() {
    let pipeline = Pipeline::new().await;
    for number in 0..8 {
        let key = number.to_string();
        pipeline
            .send_until_accepted("syslog", &key, key.as_bytes())
            .await;
    }
    while pipeline
        .blobs
        .list("raw/", None, 10)
        .await
        .unwrap()
        .paths
        .len()
        < 8
    {
        let faults = &pipeline.announced.faults;
        faults.fail_next("queue.send", ErrorKind::Retryable, FaultTiming::Before);
        pipeline
            .accepted
            .deliver(&pipeline.batcher, 1)
            .await
            .unwrap();
    }
    assert_eq!(pipeline.accepted.waiting(), 8);

    pipeline.clock.advance_ms(60 * 60 * 1000);
    open_all_parts(&pipeline).await;
    // The next batcher asks anew, so it knows of them.
    let next = pipeline.new_batcher();
    while pipeline.accepted.waiting() > 0 {
        pipeline.accepted.deliver(&next, 1).await.unwrap();
    }
    let references = pipeline.announcements().await;
    assert_eq!(references.len(), 8);
    for reference in references {
        assert_eq!(reference.table_part, FIRST_PART);
    }
}

#[tokio::test]
async fn new_raw_objects_go_to_all_open_parts() {
    let pipeline = Pipeline::new().await;
    open_all_parts(&pipeline).await;
    for number in 0..90 {
        let key = number.to_string();
        pipeline
            .send_until_accepted("syslog", &key, key.as_bytes())
            .await;
    }
    pipeline.run_batcher(1).await;
    let references = pipeline.announcements().await;
    let parts: HashSet<u64> = references.iter().map(|it| it.table_part.into()).collect();
    assert_eq!(parts.len(), 8);
}

async fn open_all_parts(pipeline: &Pipeline) {
    let since = pipeline.clock.now();
    let open = json!({ "schema_version": 1, "changes": [{ "since": since, "last": 7 }] });
    save_record(&*pipeline.kv, &kv_keys::open_parts(), &open)
        .await
        .unwrap();
}

async fn progress_of_syslog(pipeline: &Pipeline) -> SourceProgress {
    let sources = ["syslog".parse().unwrap()];
    let progress = progress_of(&*pipeline.kv, &sources).await.unwrap();
    progress.into_iter().next().unwrap()
}

/// Otherwise every machine would look silent when the batcher is behind.
#[tokio::test]
async fn a_log_is_known_to_be_on_its_way_until_it_is_in_a_raw_file() {
    let pipeline = Pipeline::new().await;
    let start = pipeline.clock.now();
    pipeline.send_until_accepted("syslog", "key", b"a").await;
    pipeline.clock.advance_ms(60 * 60 * 1000);
    let now = pipeline.clock.now();
    let progress = progress_of_syslog(&pipeline).await;
    assert!(progress.bundled_until(&now) < start);

    pipeline.run_batcher(1).await;
    let progress = progress_of_syslog(&pipeline).await;
    assert_eq!(progress.bundled_until(&now), now);
    assert!(progress.detected_until(&now) < start);
}

/// Otherwise somebody would rely on an arrival that is not there, and call the source silent.
#[tokio::test]
async fn an_arrival_is_noted_before_the_progress_whatever_fails() {
    let pipeline = Pipeline::new().await;
    pipeline.send_until_accepted("syslog", "key", b"a").await;
    let now = pipeline.clock.now();
    let arrival = kv_keys::last_arrival(&"syslog".parse().unwrap(), None);
    // One more each time. So each write is once the first that lands without the batcher knowing it.
    for failures in 1.. {
        if pipeline.accepted.waiting() == 0 {
            break;
        }
        for _ in 0..failures {
            let faults = &pipeline.kv.faults;
            faults.fail_next("kv.put_if_absent", ErrorKind::Retryable, FaultTiming::After);
        }
        let batcher = pipeline.new_batcher();
        pipeline.accepted.deliver(&batcher, 1).await.unwrap();
        let is_bundled = progress_of_syslog(&pipeline).await.bundled_until(&now) == now;
        assert!(!is_bundled || pipeline.kv.get(&arrival).await.is_ok());
    }
    assert_eq!(pipeline.accepted.dead_letters(), []);
}

/// The sender would send it again, although it is stored.
#[tokio::test]
async fn a_log_is_accepted_even_if_nobody_can_note_that_it_is_on_its_way() {
    let pipeline = Pipeline::new().await;
    let faults = &pipeline.kv.faults;
    faults.fail_next(
        "kv.put_if_absent",
        ErrorKind::Retryable,
        FaultTiming::Before,
    );
    pipeline.send_until_accepted("syslog", "key", b"a").await;
    assert_eq!(pipeline.accepted.waiting(), 1);
    assert_eq!(progress_of_syslog(&pipeline).await.received, None);
}
