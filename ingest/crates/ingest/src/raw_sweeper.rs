use std::sync::Arc;

use serde::de::DeserializeOwned;
use siem_contracts::decisions::{
    DecisionProgram, ProgramFailure, RawRetention, RetentionDecision, RetentionFacts,
};
use siem_contracts::interfaces::{BlobStore, Clock, Kv, KvRecord};
use siem_contracts::{
    ErrorKind, InterfaceError, RawObjectStatus, RawTtl, RawTtlSetting, Source, SourceId,
    SourceScope, Timestamp, kv_keys,
};

use crate::SweepReport;

const PAGE_SIZE: usize = 100;

/// Deletes raw objects that are past their time to live, if V2 allows it (invariant I2).
///
/// Anything unknown keeps the data: a missing or damaged setting, a missing or damaged status, and a
/// program that fails.
pub struct RawSweeper {
    pub kv: Arc<dyn Kv>,
    pub blobs: Arc<dyn BlobStore>,
    pub clock: Arc<dyn Clock>,
    pub retention: Arc<dyn DecisionProgram<RawRetention>>,
}

#[derive(Debug, thiserror::Error)]
enum SweepError {
    #[error(transparent)]
    Interface(#[from] InterfaceError),
    #[error("the record {0} is damaged: {1}")]
    DamagedRecord(String, serde_json::Error),
    #[error("raw retention failed: {0}")]
    Retention(#[from] ProgramFailure),
}

impl RawSweeper {
    /// Fails only if the list of sources cannot be read. Other failures are in the report.
    pub async fn sweep(&self) -> Result<SweepReport, InterfaceError> {
        let mut report = SweepReport::default();
        let mut page = None;
        loop {
            let found = self
                .kv
                .query(kv_keys::SOURCES, "", page.as_deref(), PAGE_SIZE)
                .await?;
            for record in &found.records {
                if let Err(error) = self.sweep_source(record, &mut report).await {
                    tracing::warn!(%error, source_id = record.key.sort, "a source was not swept");
                    report.failed += 1;
                }
            }
            page = found.next_page;
            if page.is_none() {
                return Ok(report);
            }
        }
    }

    async fn sweep_source(
        &self,
        source: &KvRecord,
        report: &mut SweepReport,
    ) -> Result<(), SweepError> {
        let source_id = parse::<Source>(source)?.source_id;
        let ttl_days = self.ttl_days(&source_id).await?;
        let partition = kv_keys::raw_object_statuses(&source_id);
        let mut page = None;
        loop {
            let found = self
                .kv
                .query(&partition, "", page.as_deref(), PAGE_SIZE)
                .await?;
            for record in &found.records {
                match self.sweep_object(record, ttl_days).await {
                    Ok(RetentionDecision::Delete) => report.deleted += 1,
                    Ok(RetentionDecision::Keep) => {}
                    Err(error) => {
                        tracing::warn!(%error, path = record.key.sort, "a raw object was not swept");
                        report.failed += 1;
                    }
                }
            }
            page = found.next_page;
            if page.is_none() {
                return Ok(());
            }
        }
    }

    /// None keeps data forever. That is also the answer when nobody has chosen a time to live.
    async fn ttl_days(&self, source_id: &SourceId) -> Result<Option<u32>, SweepError> {
        for scope in [SourceScope::Source(source_id.clone()), SourceScope::Global] {
            match self.kv.get(&kv_keys::raw_ttl(&scope)).await {
                Err(error) if error.kind == ErrorKind::NotFound => {}
                found => {
                    return Ok(match parse::<RawTtlSetting>(&found?)?.raw_ttl {
                        RawTtl::Forever => None,
                        RawTtl::Days(days) => Some(u32::try_from(days.get()).unwrap_or(u32::MAX)),
                    });
                }
            }
        }
        Ok(None)
    }

    async fn sweep_object(
        &self,
        record: &KvRecord,
        ttl_days: Option<u32>,
    ) -> Result<RetentionDecision, SweepError> {
        let status: RawObjectStatus = parse(record)?;
        if status.deletion_started {
            self.finish_deletion(record, &status, &record.version)
                .await?;
            return Ok(RetentionDecision::Delete);
        }
        let now = self.clock.now();
        let facts = RetentionFacts {
            now: unix_ms(&now),
            written_at: unix_ms(&status.newest_received_at),
            ttl_days,
            record_count: status.raw_object.record_count,
            records: status.states(),
        };
        let decision = self.retention.ask(&facts).await?;
        if decision == RetentionDecision::Delete {
            self.start_deletion(record, status).await?;
        }
        Ok(decision)
    }

    /// Announces the deletion in the status first. If a parser changed the status since it was read,
    /// for example because a replay failed, the write conflicts and the object stays.
    async fn start_deletion(
        &self,
        record: &KvRecord,
        mut status: RawObjectStatus,
    ) -> Result<(), SweepError> {
        status.deletion_started = true;
        let value = serde_json::to_string(&status).expect("a status is valid JSON");
        let version = self
            .kv
            .compare_and_set(&record.key, &record.version, &value, None)
            .await?;
        self.finish_deletion(record, &status, &version).await
    }

    /// Removes the status last, so that a failure in between is tried again.
    async fn finish_deletion(
        &self,
        record: &KvRecord,
        status: &RawObjectStatus,
        version: &str,
    ) -> Result<(), SweepError> {
        self.blobs.delete(&status.raw_object.path).await?;
        let value = serde_json::to_string(status).expect("a status is valid JSON");
        let already_over = self.clock.now();
        self.kv
            .compare_and_set(&record.key, version, &value, Some(&already_over))
            .await?;
        Ok(())
    }
}

fn parse<T: DeserializeOwned>(record: &KvRecord) -> Result<T, SweepError> {
    serde_json::from_str(&record.value)
        .map_err(|error| SweepError::DamagedRecord(record.key.sort.clone(), error))
}

fn unix_ms(time: &Timestamp) -> u64 {
    let unix_ms = time.unix_ms().expect("written by a clock");
    u64::try_from(unix_ms).expect("after 1970")
}
