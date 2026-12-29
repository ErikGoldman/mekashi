use std::sync::Arc;

use ingest::{InboxSweeper, KEEP_INBOX_DAYS, SweepReport};
use siem_contracts::ErrorKind;
use siem_contracts::interfaces::{BlobStore, Kv};
use siem_contracts::testing::{FaultTiming, UnverifiedInboxCleanup};

use crate::pipeline::Pipeline;

const DAY_MS: i64 = 24 * 60 * 60 * 1000;
const KEEP_MS: i64 = KEEP_INBOX_DAYS as i64 * DAY_MS;
const LARGE_BODY_BYTES: usize = 160_000;

impl Pipeline {
    async fn sweep_inbox(&self) -> SweepReport {
        let sweeper = InboxSweeper {
            kv: self.kv.clone(),
            blobs: self.blobs.clone(),
            clock: self.clock.clone(),
            cleanup: Arc::new(UnverifiedInboxCleanup),
        };
        sweeper.sweep().await.unwrap()
    }

    async fn inbox_size(&self) -> usize {
        self.blobs
            .list("inbox/", None, 10)
            .await
            .unwrap()
            .paths
            .len()
    }
}

#[tokio::test]
async fn a_body_stays_until_its_message_cannot_come_back() {
    let pipeline = Pipeline::new().await;
    let body = vec![1; LARGE_BODY_BYTES];
    pipeline.send_until_accepted("syslog", "key", &body).await;
    pipeline.run_batcher(10).await;

    pipeline.clock.advance_ms(KEEP_MS);
    assert_eq!(pipeline.sweep_inbox().await.deleted, 0);
    assert_eq!(pipeline.inbox_size().await, 1);

    pipeline.clock.advance_ms(DAY_MS);
    assert_eq!(pipeline.sweep_inbox().await.deleted, 1);
    assert_eq!(pipeline.inbox_size().await, 0);
    assert_eq!(pipeline.sweep_inbox().await, SweepReport::default());
}

#[tokio::test]
async fn a_waiting_body_is_compressed() {
    let pipeline = Pipeline::new().await;
    let body = b"the same line again\n".repeat(LARGE_BODY_BYTES / 20);
    pipeline.send_until_accepted("syslog", "key", &body).await;
    let path = pipeline.blobs.list("inbox/", None, 10).await.unwrap();
    let stored = pipeline.blobs.get(&path.paths[0]).await.unwrap();
    assert!(stored.len() < body.len() / 100);

    pipeline.run_batcher(10).await;
    assert_eq!(pipeline.announced_records().await[0].body, body);
}

#[tokio::test]
async fn a_body_that_is_in_no_raw_object_is_never_deleted() {
    let pipeline = Pipeline::new().await;
    let body = vec![1; LARGE_BODY_BYTES];
    pipeline.send_until_accepted("syslog", "key", &body).await;
    pipeline.clock.advance_ms(1_000 * DAY_MS);
    assert_eq!(pipeline.sweep_inbox().await, SweepReport::default());

    pipeline.run_batcher(10).await;
    assert_eq!(pipeline.announced_records().await[0].body, body);
}

#[tokio::test]
async fn a_failed_deletion_is_tried_again() {
    let pipeline = Pipeline::new().await;
    let body = vec![1; LARGE_BODY_BYTES];
    pipeline.send_until_accepted("syslog", "key", &body).await;
    pipeline.run_batcher(10).await;
    pipeline.clock.advance_ms(KEEP_MS + DAY_MS);

    pipeline
        .blobs
        .faults
        .fail_next("blob.delete", ErrorKind::Retryable, FaultTiming::Before);
    assert_eq!(
        pipeline.sweep_inbox().await,
        SweepReport {
            deleted: 0,
            failed: 1
        }
    );
    assert_eq!(
        pipeline.sweep_inbox().await,
        SweepReport {
            deleted: 1,
            failed: 0
        }
    );
}

#[tokio::test]
async fn a_body_stays_if_its_mark_names_another_one() {
    let pipeline = Pipeline::new().await;
    let body = vec![1; LARGE_BODY_BYTES];
    pipeline.send_until_accepted("syslog", "key", &body).await;
    pipeline.run_batcher(10).await;
    let marks = pipeline
        .kv
        .query("ingest_inbox_finished", "", None, 10)
        .await;
    let mark = marks.unwrap().records.remove(0);
    pipeline
        .kv
        .compare_and_set(&mark.key, &mark.version, "inbox/2026-01-15/other.zst", None)
        .await
        .unwrap();
    pipeline.clock.advance_ms(KEEP_MS + DAY_MS);

    let report = pipeline.sweep_inbox().await;
    assert_eq!((report.deleted, report.failed), (0, 1));
    assert_eq!(pipeline.inbox_size().await, 1);
}
