use std::sync::Arc;

use sample_service::RawObjectChecker;
use siem_contracts::identity::sha256;
use siem_contracts::interfaces::{BlobStore, Queue};
use siem_contracts::table_parts::FIRST_PART;
use siem_contracts::testing::{FaultTiming, MemoryBlobStore, MemoryQueue};
use siem_contracts::{ErrorKind, Id, RawObjectRef, SchemaVersion, SourceId, TraceId};

struct Fixture {
    blobs: Arc<MemoryBlobStore>,
    queue: MemoryQueue,
    checker: RawObjectChecker,
}

/// Stores `stored` and queues a reference that promises `promised`.
async fn fixture(stored: &[u8], promised: &[u8]) -> Fixture {
    let raw_object = RawObjectRef {
        newest_received_at: "2026-01-15T10:00:00.000Z".parse().unwrap(),
        schema_version: SchemaVersion::try_from(1).unwrap(),
        trace_id: TraceId::try_from("0".repeat(32)).unwrap(),
        raw_object_id: Id::try_from("raw-1").unwrap(),
        path: "raw/syslog/2026-01-15/raw-1".parse().unwrap(),
        source_id: SourceId::try_from("syslog").unwrap(),
        record_count: 1,
        sha256: sha256(promised),
        table_part: FIRST_PART,
        is_replay: None,
    };
    let blobs = Arc::new(MemoryBlobStore::default());
    blobs.put_new(&raw_object.path, stored).await.unwrap();
    let queue = MemoryQueue::default();
    queue
        .send(&serde_json::to_string(&raw_object).unwrap())
        .await
        .unwrap();
    let checker = RawObjectChecker {
        blobs: blobs.clone(),
    };
    Fixture {
        blobs,
        queue,
        checker,
    }
}

#[tokio::test]
async fn an_intact_object_succeeds() {
    let fixture = fixture(b"data", b"data").await;
    fixture.queue.deliver(&fixture.checker, 10).await.unwrap();
    assert_eq!(fixture.queue.waiting(), 0);
    assert!(fixture.queue.dead_letters().is_empty());
}

#[tokio::test]
async fn a_damaged_object_is_a_dead_letter() {
    let fixture = fixture(b"damaged", b"data").await;
    fixture.queue.deliver(&fixture.checker, 10).await.unwrap();
    assert_eq!(fixture.queue.dead_letters().len(), 1);
}

#[tokio::test]
async fn a_throttled_read_is_tried_again() {
    let fixture = fixture(b"data", b"data").await;
    fixture
        .blobs
        .faults
        .fail_next("blob.get", ErrorKind::Retryable, FaultTiming::Before);
    fixture.queue.deliver(&fixture.checker, 10).await.unwrap();
    assert_eq!(fixture.queue.waiting(), 1);
    fixture.queue.deliver(&fixture.checker, 10).await.unwrap();
    assert_eq!(fixture.queue.waiting(), 0);
}
