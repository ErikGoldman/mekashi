//! Invariant I2: a raw object is deleted only when V2 allows it.

use std::num::NonZeroU64;
use std::sync::Arc;

use ingest::{KEEP_INBOX_DAYS, RawSweeper, SweepReport};
use siem_contracts::decisions::{
    DecisionProgram, ProgramFailure, RawRetention, RetentionDecision, RetentionFacts,
};
use siem_contracts::interfaces::{BlobStore, Kv, KvKey, Queue};
use siem_contracts::own_logs::OwnSource;
use siem_contracts::testing::{FakeDecisionProgram, FaultTiming, UnverifiedRetention};
use siem_contracts::{
    ErrorKind, RawObjectRef, RawTtl, RawTtlSetting, SchemaVersion, SourceId, SourceScope, kv_keys,
};

use crate::pipeline::{Pipeline, submission};

const DAY_MS: i64 = 24 * 60 * 60 * 1000;
const NOTHING: SweepReport = SweepReport {
    deleted: 0,
    failed: 0,
};
const ONE_DELETED: SweepReport = SweepReport {
    deleted: 1,
    failed: 0,
};
const ONE_FAILED: SweepReport = SweepReport {
    deleted: 0,
    failed: 1,
};

fn days(days: u64) -> RawTtl {
    RawTtl::Days(NonZeroU64::new(days).unwrap())
}

fn only(source_id: &str) -> SourceScope {
    SourceScope::Source(SourceId::try_from(source_id).unwrap())
}

impl Pipeline {
    async fn stored_object(&self, source_id: &str) -> RawObjectRef {
        self.send_until_accepted(source_id, "key", b"log").await;
        self.run_batcher(10).await;
        self.announcements().await.remove(0)
    }

    async fn set_states(&self, reference: &RawObjectRef, states: &str) {
        let key = kv_keys::raw_object_status(&reference.source_id, &reference.path);
        let record = self.kv.get(&key).await.unwrap();
        let mut status = self.status(reference).await.unwrap();
        status.record_states = states.parse().unwrap();
        let value = serde_json::to_string(&status).unwrap();
        self.kv
            .compare_and_set(&key, &record.version, &value, None)
            .await
            .unwrap();
    }

    async fn set_ttl(&self, scope: SourceScope, raw_ttl: RawTtl) {
        let key = kv_keys::raw_ttl(&scope);
        let setting = RawTtlSetting {
            schema_version: SchemaVersion::try_from(1).unwrap(),
            scope,
            raw_ttl,
        };
        self.write(&key, &serde_json::to_string(&setting).unwrap())
            .await;
    }

    async fn write(&self, key: &KvKey, value: &str) {
        match self
            .kv
            .batch_get(std::slice::from_ref(key))
            .await
            .unwrap()
            .remove(0)
        {
            Some(record) => self
                .kv
                .compare_and_set(key, &record.version, value, None)
                .await
                .unwrap(),
            None => self.kv.put_if_absent(key, value, None).await.unwrap(),
        };
    }

    fn sweeper(&self, retention: Arc<dyn DecisionProgram<RawRetention>>) -> RawSweeper {
        RawSweeper {
            kv: self.kv.clone(),
            blobs: self.blobs.clone(),
            clock: self.clock.clone(),
            retention,
        }
    }

    async fn sweep_with(&self, retention: Arc<dyn DecisionProgram<RawRetention>>) -> SweepReport {
        self.sweeper(retention).sweep().await.unwrap()
    }

    /// How many files a sweep would delete with this setting.
    async fn preview(&self, scope: SourceScope, raw_ttl: RawTtl) -> u64 {
        let setting = RawTtlSetting {
            schema_version: SchemaVersion::try_from(1).unwrap(),
            scope,
            raw_ttl,
        };
        let sweeper = self.sweeper(Arc::new(UnverifiedRetention));
        sweeper.preview(&setting).await.unwrap().files
    }

    async fn sweep(&self) -> SweepReport {
        self.sweep_with(Arc::new(UnverifiedRetention)).await
    }

    async fn exists(&self, reference: &RawObjectRef) -> bool {
        self.blobs.get(&reference.path).await.is_ok()
    }
}

#[tokio::test]
async fn a_finished_object_is_deleted_when_its_time_is_over_and_not_before() {
    let pipeline = Pipeline::new().await;
    let object = pipeline.stored_object("syslog").await;
    pipeline.set_ttl(SourceScope::Global, days(30)).await;
    pipeline.set_states(&object, "p").await;

    pipeline.clock.advance_ms(30 * DAY_MS - 1);
    assert_eq!(pipeline.sweep().await, NOTHING);
    assert!(pipeline.exists(&object).await);

    pipeline.clock.advance_ms(1);
    assert_eq!(pipeline.sweep().await, ONE_DELETED);
    assert!(!pipeline.exists(&object).await);
    assert_eq!(pipeline.sweep().await, NOTHING);

    assert!(pipeline.status(&object).await.unwrap().deletion_started);
    pipeline
        .clock
        .advance_ms(i64::from(KEEP_INBOX_DAYS) * DAY_MS);
    assert!(pipeline.status(&object).await.is_none());
    assert_eq!(pipeline.sweep().await, NOTHING);
}

#[tokio::test]
async fn an_unfinished_record_keeps_the_object_until_it_is_resolved() {
    let pipeline = Pipeline::new().await;
    let object = pipeline.stored_object("syslog").await;
    pipeline.set_ttl(SourceScope::Global, days(1)).await;
    pipeline.clock.advance_ms(1_000 * DAY_MS);
    assert_eq!(pipeline.sweep().await, NOTHING);
    assert!(pipeline.exists(&object).await);

    pipeline.set_states(&object, "d").await;
    assert_eq!(pipeline.sweep().await, ONE_DELETED);
}

#[tokio::test]
async fn a_source_follows_its_own_time_to_live_and_otherwise_the_global_one() {
    let pipeline = Pipeline::new().await;
    let syslog = pipeline.stored_object("syslog").await;
    let cloudtrail = pipeline.stored_object("cloudtrail").await;
    for object in [&syslog, &cloudtrail] {
        pipeline.set_states(object, "p").await;
    }
    pipeline.clock.advance_ms(10 * DAY_MS);
    assert_eq!(
        pipeline.sweep().await,
        NOTHING,
        "nobody chose a time to live"
    );

    pipeline.set_ttl(only("syslog"), RawTtl::Forever).await;
    pipeline.set_ttl(SourceScope::Global, days(10)).await;
    assert_eq!(pipeline.sweep().await, ONE_DELETED);
    assert!(pipeline.exists(&syslog).await);
    assert!(!pipeline.exists(&cloudtrail).await);

    pipeline.set_ttl(only("syslog"), days(20)).await;
    assert_eq!(pipeline.sweep().await, NOTHING);
    pipeline.set_ttl(only("syslog"), days(5)).await;
    assert_eq!(pipeline.sweep().await, ONE_DELETED);
}

#[tokio::test]
async fn an_unknown_answer_keeps_the_object() {
    let pipeline = Pipeline::new().await;
    let object = pipeline.stored_object("syslog").await;
    pipeline.set_states(&object, "p").await;
    pipeline.set_ttl(SourceScope::Global, days(1)).await;
    pipeline.clock.advance_ms(2 * DAY_MS);

    let broken_program = Arc::new(FakeDecisionProgram::<RawRetention>::default());
    assert_eq!(pipeline.sweep_with(broken_program).await, ONE_FAILED);

    let own_ttl = kv_keys::raw_ttl(&only("syslog"));
    pipeline.write(&own_ttl, "damaged").await;
    assert_eq!(pipeline.sweep().await, ONE_FAILED);
    pipeline.set_ttl(only("syslog"), days(1)).await;

    pipeline.set_states(&object, "pp").await;
    assert_eq!(pipeline.sweep().await, NOTHING, "the status is too long");
    assert!(pipeline.exists(&object).await);
}

#[tokio::test]
async fn an_interrupted_deletion_is_finished_by_the_next_run() {
    for operation in ["kv.compare_and_set", "blob.delete"] {
        for timing in [FaultTiming::Before, FaultTiming::After] {
            let pipeline = Pipeline::new().await;
            let object = pipeline.stored_object("syslog").await;
            pipeline.set_states(&object, "p").await;
            pipeline.set_ttl(SourceScope::Global, days(1)).await;
            pipeline.clock.advance_ms(DAY_MS);
            let faults = match operation {
                "blob.delete" => &pipeline.blobs.faults,
                _ => &pipeline.kv.faults,
            };
            faults.fail_next(operation, ErrorKind::Retryable, timing);

            assert_eq!(pipeline.sweep().await, ONE_FAILED);
            assert_eq!(pipeline.sweep().await.failed, 0, "{operation} {timing:?}");
            assert!(!pipeline.exists(&object).await);
            assert!(pipeline.status(&object).await.unwrap().deletion_started);
        }
    }
}

#[tokio::test]
async fn a_started_deletion_is_finished_even_if_the_time_to_live_grows() {
    let pipeline = Pipeline::new().await;
    let object = pipeline.stored_object("syslog").await;
    pipeline.set_states(&object, "p").await;
    pipeline.set_ttl(SourceScope::Global, days(1)).await;
    pipeline.clock.advance_ms(DAY_MS);
    pipeline
        .blobs
        .faults
        .fail_next("blob.delete", ErrorKind::Retryable, FaultTiming::Before);
    assert_eq!(pipeline.sweep().await, ONE_FAILED);
    assert!(pipeline.status(&object).await.unwrap().deletion_started);

    pipeline.set_ttl(SourceScope::Global, RawTtl::Forever).await;
    assert_eq!(pipeline.sweep().await.failed, 0);
    assert!(!pipeline.exists(&object).await);
}

/// Its logs are in the table, so they must not wait for a parser again.
#[tokio::test]
async fn a_late_message_does_not_bring_a_deleted_object_back() {
    let pipeline = Pipeline::new().await;
    pipeline.send_until_accepted("syslog", "a", b"a log").await;
    let message = pipeline.accepted.waiting_bodies().remove(0);
    pipeline.run_batcher(10).await;
    let object = pipeline.announcements().await.remove(0);
    pipeline.set_states(&object, "p").await;
    pipeline.set_ttl(SourceScope::Global, days(1)).await;
    pipeline.clock.advance_ms(DAY_MS);
    assert_eq!(pipeline.sweep().await, ONE_DELETED);

    pipeline.accepted.send(&message).await.unwrap();
    pipeline.run_batcher(10).await;
    assert_eq!(pipeline.announcements().await, []);
    assert!(pipeline.status(&object).await.unwrap().deletion_started);
    pipeline.sweep().await;
    assert!(!pipeline.exists(&object).await);
}

/// Changes the status while V2 thinks, as a parser does when a replay fails.
struct ParserChangesStatus {
    pipeline: Arc<Pipeline>,
    object: RawObjectRef,
}

#[async_trait::async_trait]
impl DecisionProgram<RawRetention> for ParserChangesStatus {
    async fn ask(&self, facts: &RetentionFacts) -> Result<RetentionDecision, ProgramFailure> {
        self.pipeline.set_states(&self.object, "w").await;
        UnverifiedRetention.ask(facts).await
    }
}

#[tokio::test]
async fn an_object_stays_when_a_record_fails_again_during_the_sweep() {
    let pipeline = Arc::new(Pipeline::new().await);
    let object = pipeline.stored_object("syslog").await;
    pipeline.set_states(&object, "p").await;
    pipeline.set_ttl(SourceScope::Global, days(1)).await;
    pipeline.clock.advance_ms(DAY_MS);

    let retention = Arc::new(ParserChangesStatus {
        pipeline: pipeline.clone(),
        object: object.clone(),
    });
    assert_eq!(pipeline.sweep_with(retention).await, ONE_FAILED);
    assert!(pipeline.exists(&object).await);
    assert_eq!(pipeline.sweep().await, NOTHING);
}

#[tokio::test]
async fn a_preview_counts_what_the_setting_would_delete_and_deletes_nothing() {
    let pipeline = Pipeline::new().await;
    let syslog = pipeline.stored_object("syslog").await;
    let cloudtrail = pipeline.stored_object("cloudtrail").await;
    let unfinished = pipeline.stored_object("cloudtrail").await;
    for object in [&syslog, &cloudtrail] {
        pipeline.set_states(object, "p").await;
    }
    pipeline.set_ttl(only("syslog"), RawTtl::Forever).await;
    pipeline.clock.advance_ms(10 * DAY_MS);
    for (scope, raw_ttl, files) in [
        (SourceScope::Global, days(10), 1),
        (SourceScope::Global, days(11), 0),
        (SourceScope::Global, RawTtl::Forever, 0),
        (only("syslog"), days(10), 1),
        (only("cloudtrail"), days(10), 1),
    ] {
        assert_eq!(
            pipeline.preview(scope.clone(), raw_ttl).await,
            files,
            "{scope:?}"
        );
    }
    assert_eq!(pipeline.sweep().await, NOTHING);
    pipeline.set_ttl(SourceScope::Global, days(10)).await;
    assert_eq!(pipeline.sweep().await, ONE_DELETED);
    assert!(pipeline.exists(&syslog).await && pipeline.exists(&unfinished).await);
}

#[tokio::test]
async fn what_this_system_wrote_about_itself_is_deleted_too() {
    let pipeline = Pipeline::new().await;
    let source_id = OwnSource::Audit.id();
    let submission = submission("key", b"log");
    let endpoint = &pipeline.endpoint;
    endpoint.accept(source_id, submission).await.unwrap();
    pipeline.run_batcher(10).await;
    let object = pipeline.announcements().await.remove(0);
    pipeline.set_ttl(SourceScope::Global, days(30)).await;
    pipeline.set_states(&object, "p").await;
    pipeline.clock.advance_ms(30 * DAY_MS);
    assert_eq!(pipeline.sweep().await, ONE_DELETED);
}
