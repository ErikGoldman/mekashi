use std::sync::Arc;

use serde::de::DeserializeOwned;
use siem_contracts::decisions::{
    DecisionProgram, ProgramFailure, RawRetention, RetentionDecision, RetentionFacts,
};
use siem_contracts::interfaces::{BlobStore, Clock, Kv, KvRecord};
use siem_contracts::own_logs::OwnSource;
use siem_contracts::settings::{all_records, find_record, setting_for_source};
use siem_contracts::{
    ErrorKind, InterfaceError, RawObjectStatus, RawTtl, RawTtlSetting, Source, SourceId,
    SourceScope, Timestamp, kv_keys,
};

use crate::{DAY_MS, LONGER_THAN_ANY_MESSAGE_DAYS, SweepPreview, SweepReport};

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
        for source_id in self.source_ids().await? {
            if let Err(error) = self.sweep_source(&source_id, &mut report).await {
                tracing::warn!(%error, source_id = source_id.as_str(), "a source was not swept");
                report.failed += 1;
            }
        }
        Ok(report)
    }

    /// Those of this system itself have no record, because nobody outside may send to them.
    async fn source_ids(&self) -> Result<Vec<SourceId>, InterfaceError> {
        let sources: Vec<Source> = all_records(&*self.kv, kv_keys::SOURCES).await?;
        let outside = sources.into_iter().map(|source| source.source_id);
        Ok(outside.chain(OwnSource::ALL.map(OwnSource::id)).collect())
    }

    async fn sweep_source(
        &self,
        source_id: &SourceId,
        report: &mut SweepReport,
    ) -> Result<(), SweepError> {
        let ttl_days = self.ttl_days(source_id).await?;
        let partition = kv_keys::raw_object_statuses(source_id);
        let mut page = None;
        loop {
            let found = self
                .kv
                .query(&partition, "", page.as_deref(), PAGE_SIZE)
                .await?;
            for record in &found.records {
                match self.sweep_object(record, ttl_days).await {
                    Ok(is_deleted) => report.deleted += u64::from(is_deleted),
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
    async fn ttl_days(&self, source_id: &SourceId) -> Result<Option<u32>, InterfaceError> {
        let setting: Option<RawTtlSetting> =
            setting_for_source(&*self.kv, kv_keys::raw_ttl, source_id).await?;
        Ok(setting.and_then(|setting| in_days(setting.raw_ttl)))
    }

    /// What the next sweep would delete if this were the setting. It changes nothing.
    pub async fn preview(&self, setting: &RawTtlSetting) -> Result<SweepPreview, InterfaceError> {
        let mut preview = SweepPreview::default();
        for source_id in self.source_ids().await? {
            if !self.applies_to(setting, &source_id).await? {
                continue;
            }
            let partition = kv_keys::raw_object_statuses(&source_id);
            let statuses: Vec<RawObjectStatus> = all_records(&*self.kv, &partition).await?;
            for status in statuses.iter().filter(|it| !it.deletion_started) {
                let decision = self.decide(status, in_days(setting.raw_ttl)).await;
                let decision = decision.map_err(|error| {
                    InterfaceError::new(ErrorKind::Retryable, format!("no preview: {error}"))
                })?;
                if decision == RetentionDecision::Delete {
                    preview.files += 1;
                    preview.records += status.raw_object.record_count;
                }
            }
        }
        Ok(preview)
    }

    async fn applies_to(
        &self,
        setting: &RawTtlSetting,
        source_id: &SourceId,
    ) -> Result<bool, InterfaceError> {
        match &setting.scope {
            SourceScope::Source(only) => Ok(only == source_id),
            SourceScope::Global => {
                let own = kv_keys::raw_ttl(&SourceScope::Source(source_id.clone()));
                let own: Option<RawTtlSetting> = find_record(&*self.kv, &own).await?;
                Ok(own.is_none())
            }
        }
    }

    /// Returns whether this was the sweep that deleted the object.
    async fn sweep_object(
        &self,
        record: &KvRecord,
        ttl_days: Option<u32>,
    ) -> Result<bool, SweepError> {
        let status: RawObjectStatus = parse(record)?;
        if status.deletion_started {
            // The last sweep can have stopped in between, and a late message can have brought the object back.
            self.blobs.delete(&status.raw_object.path).await?;
            return Ok(false);
        }
        let decision = self.decide(&status, ttl_days).await?;
        if decision == RetentionDecision::Delete {
            self.delete(record, status).await?;
        }
        Ok(decision == RetentionDecision::Delete)
    }

    async fn decide(
        &self,
        status: &RawObjectStatus,
        ttl_days: Option<u32>,
    ) -> Result<RetentionDecision, ProgramFailure> {
        let now = self.clock.now();
        let facts = RetentionFacts {
            now: unix_ms(&now),
            written_at: unix_ms(&status.raw_object.newest_received_at),
            ttl_days,
            record_count: status.raw_object.record_count,
            records: status.record_states.states(),
        };
        self.retention.ask(&facts).await
    }

    /// Announces the deletion in the status first. If a parser changed the status since it was read,
    /// for example because a replay failed, the write conflicts and the object stays.
    ///
    /// The status stays for as long as a message about the object can come. Otherwise a late one would give the object a new
    /// status, in which its logs wait for ever.
    async fn delete(
        &self,
        record: &KvRecord,
        mut status: RawObjectStatus,
    ) -> Result<(), SweepError> {
        status.deletion_started = true;
        let value = serde_json::to_string(&status).expect("a status is valid JSON");
        let forgotten_at = self.after_any_message();
        self.kv
            .compare_and_set(&record.key, &record.version, &value, Some(&forgotten_at))
            .await?;
        Ok(self.blobs.delete(&status.raw_object.path).await?)
    }

    fn after_any_message(&self) -> Timestamp {
        let now = self
            .clock
            .now()
            .unix_ms()
            .expect("the clock gives real days");
        let end = now + i64::from(LONGER_THAN_ANY_MESSAGE_DAYS) * DAY_MS;
        Timestamp::from_unix_ms(end).expect("a four-digit year")
    }
}

fn in_days(raw_ttl: RawTtl) -> Option<u32> {
    match raw_ttl {
        RawTtl::Forever => None,
        RawTtl::Days(days) => Some(u32::try_from(days.get()).unwrap_or(u32::MAX)),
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
