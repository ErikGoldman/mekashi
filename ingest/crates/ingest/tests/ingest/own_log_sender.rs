use std::sync::Arc;

use ingest::OwnLogSender;
use serde_json::{Value, json};
use siem_contracts::ErrorKind;
use siem_contracts::interfaces::{Clock, Kv};
use siem_contracts::own_logs::{OwnLog, OwnSource};
use siem_contracts::settings::expire_record;
use siem_contracts::testing::{FaultTiming, Faulty};

use crate::pipeline::Pipeline;

const LONG_ENOUGH_MS: i64 = 5_000;

impl Pipeline {
    fn own_log_sender(&self, kv: Arc<dyn Kv>) -> OwnLogSender {
        OwnLogSender {
            kv,
            blobs: self.blobs.clone(),
            queue: self.accepted.clone(),
            clock: self.clock.clone(),
        }
    }

    async fn send_own_logs(&self) -> u64 {
        let sender = self.own_log_sender(self.kv.clone());
        sender.send_waiting().await.unwrap()
    }

    fn own_log(&self, text: &str) -> OwnLog {
        let Value::Object(fields) = json!({ "text": text }) else {
            unreachable!()
        };
        OwnLog::new(OwnSource::Audit, self.clock.now(), fields)
    }
}

#[tokio::test]
async fn an_own_log_is_stored_like_any_other() {
    let pipeline = Pipeline::new().await;
    let small = pipeline.own_log("small");
    let large = pipeline.own_log(&"x".repeat(300_000));
    small.leave(&*pipeline.kv, "1").await.unwrap();
    large.leave(&*pipeline.kv, "2").await.unwrap();
    assert_eq!(pipeline.send_own_logs().await, 0, "it can be taken back");

    pipeline.clock.advance_ms(LONG_ENOUGH_MS);
    assert_eq!(pipeline.send_own_logs().await, 2);
    assert_eq!(pipeline.send_own_logs().await, 0);
    pipeline.run_batcher(10).await;
    let records = pipeline.announced_records().await;
    let bodies: Vec<_> = records.iter().map(|it| it.body.clone()).collect();
    assert!(bodies.contains(&small.body()) && bodies.contains(&large.body()));
    assert!(records.iter().all(|it| it.source_id == "mekashi_audit"));
}

#[tokio::test]
async fn a_log_that_was_taken_back_is_not_sent() {
    let pipeline = Pipeline::new().await;
    let log = pipeline.own_log("it did not happen");
    let left = log.leave(&*pipeline.kv, "1").await.unwrap();
    let now = pipeline.clock.now();
    expire_record(&*pipeline.kv, &left, &now).await.unwrap();
    pipeline.clock.advance_ms(LONG_ENOUGH_MS);
    assert_eq!(pipeline.send_own_logs().await, 0);
}

#[tokio::test]
async fn a_log_stays_until_the_queue_has_it() {
    let pipeline = Pipeline::new().await;
    let log = pipeline.own_log("important");
    log.leave(&*pipeline.kv, "1").await.unwrap();
    pipeline.clock.advance_ms(LONG_ENOUGH_MS);
    let failing = Arc::new(Faulty::new(pipeline.accepted.clone()));
    let faults = &failing.faults;
    faults.fail_next("queue.send", ErrorKind::Retryable, FaultTiming::Before);
    let sender = OwnLogSender {
        queue: failing.clone(),
        ..pipeline.own_log_sender(pipeline.kv.clone())
    };
    sender.send_waiting().await.unwrap_err();
    assert_eq!(pipeline.accepted.waiting(), 0);
    assert_eq!(sender.send_waiting().await.unwrap(), 1);
    assert_eq!(pipeline.accepted.waiting(), 1);
}

/// Otherwise Storage could not tell that both are the same.
#[tokio::test]
async fn a_log_that_is_sent_twice_keeps_its_id() {
    let pipeline = Pipeline::new().await;
    let log = pipeline.own_log("once");
    log.leave(&*pipeline.kv, "1").await.unwrap();
    pipeline.clock.advance_ms(LONG_ENOUGH_MS);
    let failing = Arc::new(Faulty::new(pipeline.kv.clone()));
    let faults = &failing.faults;
    faults.fail_next(
        "kv.compare_and_set",
        ErrorKind::Retryable,
        FaultTiming::Before,
    );
    let sender = pipeline.own_log_sender(failing.clone());
    sender.send_waiting().await.unwrap_err();
    assert_eq!(sender.send_waiting().await.unwrap(), 1);

    pipeline.run_batcher(10).await;
    let mut records = pipeline.announced_records().await;
    assert_eq!(records.len(), 2);
    records.dedup();
    assert_eq!(records.len(), 1);
}
