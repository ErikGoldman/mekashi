use std::sync::Arc;

use siem_contracts::decisions::{BatchDisposition, BatchSplit, RecordFraming};
use siem_contracts::interfaces::{BlobStore, Queue};
use siem_contracts::testing::{FakeDecisionProgram, FaultTiming};
use siem_contracts::{ErrorKind, raw_object};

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

    let counts: Vec<(String, u64)> = pipeline
        .announcements()
        .await
        .iter()
        .map(|reference| (reference.source_id.to_string(), reference.record_count))
        .collect();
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

/// A program without a planned answer fails, as if it had crashed.
#[tokio::test]
async fn a_batch_is_retried_when_a_program_of_the_core_is_down() {
    let pipeline = Pipeline::new().await;
    pipeline.send_until_accepted("syslog", "key", b"a").await;
    let [
        mut without_framing,
        mut without_split,
        mut without_disposition,
    ] = std::array::from_fn(|_| pipeline.new_batcher());
    without_framing.writer.framing = Arc::new(FakeDecisionProgram::<RecordFraming>::default());
    without_split.split = Arc::new(FakeDecisionProgram::<BatchSplit>::default());
    without_disposition.disposition = Arc::new(FakeDecisionProgram::<BatchDisposition>::default());
    for broken in [without_framing, without_split, without_disposition] {
        pipeline.accepted.deliver(&broken, 10).await.unwrap();
        assert_eq!(pipeline.accepted.waiting(), 1);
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
