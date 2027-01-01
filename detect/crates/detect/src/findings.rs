//! For checks that run again and again. A check stores what it found before it sends the signal. So one that
//! stops in between is repeated with the same finding, and gives the same signal.

use std::sync::Arc;

use serde::Serialize;
use serde::de::DeserializeOwned;
use siem_contracts::decisions::ProgramFailure;
use siem_contracts::interfaces::{Kv, KvKey, KvRecord, Queue};
use siem_contracts::settings::{find_with_version, read_record};
use siem_contracts::{ErrorKind, InterfaceError, Signal, Timestamp, TraceId};
use uuid::Uuid;

use crate::signals::entity_rows;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CheckReport {
    /// How many signals were sent.
    pub told: u64,
    /// How many senders or entities could not be checked.
    pub failed: u64,
}

#[derive(Debug, thiserror::Error)]
pub(crate) enum CheckError {
    #[error(transparent)]
    Interface(#[from] InterfaceError),
    #[error("alarm: the check failed: {0}")]
    Program(#[from] ProgramFailure),
}

impl CheckReport {
    /// `is_told` says whether a signal was sent.
    pub(crate) fn count(&mut self, is_told: Result<bool, CheckError>) {
        match is_told {
            Ok(is_told) => self.told += u64::from(is_told),
            Err(error) => {
                tracing::warn!(%error, "something was not checked");
                self.failed += 1;
            }
        }
    }
}

/// Where the signals of a check go.
#[derive(Clone)]
pub struct SignalOutlet {
    /// Read by Scoring.
    pub signals: Arc<dyn Queue>,
    /// Read by Storage.
    pub signal_rows: Arc<dyn Queue>,
    /// Read by Storage.
    pub entity_rows: Arc<dyn Queue>,
}

impl SignalOutlet {
    /// Storage hears of it first, so that Scoring never knows a signal that nobody can load.
    pub(crate) async fn send(&self, signal: &Signal) -> Result<(), InterfaceError> {
        let message = serde_json::to_string(signal).expect("a signal is valid JSON");
        self.signal_rows.send(&message).await?;
        for row in entity_rows(signal) {
            let row = serde_json::to_string(&row).expect("a row is valid JSON");
            self.entity_rows.send(&row).await?;
        }
        self.signals.send(&message).await
    }
}

/// What an earlier check found, with its version. Both are missing before the first finding.
pub(crate) struct Note<T> {
    pub finding: Option<T>,
    version: Option<String>,
}

impl<T: Serialize + DeserializeOwned> Note<T> {
    pub async fn read(kv: &dyn Kv, key: &KvKey) -> Result<Self, InterfaceError> {
        Ok(Self::of(find_with_version(kv, key).await?))
    }

    /// In the order of the keys. Only the sender of a damaged note has an error.
    pub async fn read_all(
        kv: &dyn Kv,
        keys: &[KvKey],
    ) -> Result<Vec<Result<Self, InterfaceError>>, InterfaceError> {
        let records = kv.batch_get(keys).await?.into_iter();
        let with_version = |record: KvRecord| Ok((read_record(&record)?, record.version));
        Ok(records
            .map(|record| Ok(Self::of(record.map(with_version).transpose()?)))
            .collect())
    }

    fn of(found: Option<(Option<T>, String)>) -> Self {
        let (finding, version) = found.unzip();
        Self {
            finding: finding.flatten(),
            version,
        }
    }

    /// Fails with a conflict if another check changed the note.
    pub async fn replace(
        self,
        kv: &dyn Kv,
        key: &KvKey,
        finding: Option<T>,
    ) -> Result<Self, InterfaceError> {
        let value = serde_json::to_string(&finding).expect("a finding is valid JSON");
        let version = match self.version {
            None => kv.put_if_absent(key, &value, None).await?,
            Some(version) => kv.compare_and_set(key, &version, &value, None).await?,
        };
        Ok(Self {
            finding,
            version: Some(version),
        })
    }
}

/// Of the queries of one check.
pub(crate) fn new_trace_id() -> TraceId {
    let trace_id = TraceId::try_from(Uuid::new_v4().simple().to_string());
    trace_id.expect("hex digits")
}

pub(crate) fn earlier(time: &Timestamp, milliseconds: u64) -> Result<Timestamp, InterfaceError> {
    let earlier = unix_ms(time).saturating_sub(milliseconds);
    let earlier = i64::try_from(earlier).expect("a time that was an i64 before");
    Timestamp::from_unix_ms(earlier).map_err(|error| {
        InterfaceError::new(ErrorKind::Permanent, format!("the clock is wrong: {error}"))
    })
}

/// A time before 1970 counts as 1970.
pub(crate) fn unix_ms(time: &Timestamp) -> u64 {
    let milliseconds = time.unix_ms().unwrap_or(0);
    u64::try_from(milliseconds).unwrap_or(0)
}
