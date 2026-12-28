//! Invariant I1: every acknowledged record ends up in an announced raw object.

use siem_contracts::ErrorKind;
use siem_contracts::testing::{FaultTiming, Faults};

use crate::pipeline::{FoundRecord, Pipeline};

const LARGE_BODY_BYTES: usize = 160_000;

fn faults<'a>(pipeline: &'a Pipeline, place: &str) -> &'a Faults {
    match place {
        "kv" => &pipeline.kv.faults,
        "blobs" => &pipeline.blobs.faults,
        "accepted" => &pipeline.accepted.faults,
        "announced" => &pipeline.announced.faults,
        "counted" => &pipeline.counted.faults,
        other => panic!("{other}"),
    }
}

/// Sends a small and a large body to two sources, runs the batcher, and returns what was
/// acknowledged and what was found.
async fn send_and_collect(pipeline: &Pipeline) -> (Vec<FoundRecord>, Vec<FoundRecord>) {
    let mut acknowledged = Vec::new();
    for source_id in ["syslog", "cloudtrail"] {
        for (key, body) in [("small", vec![1; 10]), ("large", vec![2; LARGE_BODY_BYTES])] {
            acknowledged.push(FoundRecord {
                source_id: source_id.to_owned(),
                record_id: pipeline.send_until_accepted(source_id, key, &body).await,
                body,
            });
        }
    }
    acknowledged.sort();
    pipeline.run_batcher(3).await;
    assert!(pipeline.accepted.dead_letters().is_empty());
    let mut found = pipeline.announced_records().await;
    // A retry can store a record twice. Its ID stays the same, so Storage hides the copy.
    found.dedup();
    (acknowledged, found)
}

#[tokio::test]
async fn a_failure_at_any_step_loses_nothing() {
    let steps = [
        ("kv", "kv.get", 4),
        ("blobs", "blob.put_new", 6),
        ("blobs", "blob.get", 2),
        ("accepted", "queue.send", 4),
        ("announced", "queue.send", 4),
        ("counted", "queue.send", 4),
        ("kv", "kv.put_if_absent", 6),
    ];
    for (place, operation, calls) in steps {
        for timing in [FaultTiming::Before, FaultTiming::After] {
            for kind in [ErrorKind::Retryable, ErrorKind::Denied] {
                for failures in 1..=calls {
                    let pipeline = Pipeline::new().await;
                    for _ in 0..failures {
                        faults(&pipeline, place).fail_next(operation, kind, timing);
                    }
                    let (acknowledged, found) = send_and_collect(&pipeline).await;
                    assert_eq!(
                        found, acknowledged,
                        "{failures} x {kind} in {place} {operation}, {timing:?}"
                    );
                }
            }
        }
    }
}

#[tokio::test]
async fn random_failures_and_duplicates_lose_nothing() {
    for seed in 0..200 {
        let mut random = Random(seed);
        let pipeline = Pipeline::new().await;
        let places = [
            ("blobs", "blob.put_new"),
            ("blobs", "blob.get"),
            ("accepted", "queue.send"),
            ("announced", "queue.send"),
            ("counted", "queue.send"),
            ("kv", "kv.put_if_absent"),
        ];
        for _ in 0..random.below(12) {
            let (place, operation) = places[random.below(places.len())];
            let timing = [FaultTiming::Before, FaultTiming::After][random.below(2)];
            faults(&pipeline, place).fail_next(operation, ErrorKind::Retryable, timing);
        }
        let mut acknowledged = Vec::new();
        for index in 0..random.below(15) + 1 {
            if random.below(3) == 0 {
                pipeline.accepted.duplicate_next();
            }
            let source_id = ["syslog", "cloudtrail"][random.below(2)];
            let body = vec![index as u8; [1, 1_000, LARGE_BODY_BYTES][random.below(3)]];
            acknowledged.push(FoundRecord {
                source_id: source_id.to_owned(),
                record_id: pipeline
                    .send_until_accepted(source_id, &index.to_string(), &body)
                    .await,
                body,
            });
        }
        acknowledged.sort();
        pipeline.accepted.reverse_next();
        pipeline.run_batcher(random.below(5) + 1).await;
        let mut found = pipeline.announced_records().await;
        found.dedup();
        assert_eq!(found, acknowledged, "seed {seed}");
    }
}

/// SplitMix64, so a failing seed can be repeated.
struct Random(u64);

impl Random {
    fn below(&mut self, limit: usize) -> usize {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut mixed = self.0;
        mixed = (mixed ^ (mixed >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        mixed = (mixed ^ (mixed >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        ((mixed ^ (mixed >> 31)) % limit as u64) as usize
    }
}
