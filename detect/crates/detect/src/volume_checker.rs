use std::collections::BTreeMap;
use std::sync::Arc;

use serde::{Deserialize, Serialize};
use siem_contracts::decisions::{
    DecisionProgram, NotedFinding, VolumeCheck, VolumeDecision, VolumeFacts,
};
use siem_contracts::interfaces::{Clock, Kv, KvKey, Queue};
use siem_contracts::settings::all_records;
use siem_contracts::{InterfaceError, Signal, SourceId, TimeWindow};

use crate::findings::{
    CheckError, CheckReport, Note, SignalOutlet, earlier, new_trace_id, unix_ms,
};
use crate::signals::{surge_alert, volume_signal};
use crate::{LogSpending, SourceVolume, Volumes};

const MINUTE_MS: u64 = 60 * 1000;
const HOUR_MS: u64 = 60 * MINUTE_MS;
const PAUSE_MS: u64 = 24 * HOUR_MS;
/// Logs that arrived later than this may not be counted in the table yet, and would look like a drop.
const COUNTED_AFTER_MS: u64 = 10 * MINUTE_MS;
/// A whole week, so that the same day of the week is among them.
const DAYS: u32 = 7;
const FACTOR: u64 = 3;
const LEAST_LOGS: u64 = 100;
const FINDINGS: &str = "volume";

/// Raises a signal when a source sent far fewer or far more logs in the last hour than in the same hour of each
/// of the last seven days.
///
/// People hear of a surge at once, with what it is likely to cost.
///
/// The proved program V37 decides. Something must call [`check`](Self::check) again and again.
pub struct VolumeChecker {
    pub kv: Arc<dyn Kv>,
    pub volumes: Arc<dyn Volumes>,
    pub outlet: SignalOutlet,
    /// Read by the Console.
    pub alerts: Arc<dyn Queue>,
    pub clock: Arc<dyn Clock>,
    pub program: Arc<dyn DecisionProgram<VolumeCheck>>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VolumeChangeKind {
    Drop,
    Surge,
}

/// The newest finding about a source.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct VolumeChange {
    pub kind: VolumeChangeKind,
    pub volume: SourceVolume,
    /// The hour that was compared.
    pub window: TimeWindow,
    /// Its signal was sent.
    pub is_told: bool,
}

impl VolumeChecker {
    /// Fails only if the volumes or the earlier findings cannot be read. Other failures are in the report.
    pub async fn check(&self) -> Result<CheckReport, InterfaceError> {
        let end = earlier(&self.clock.now(), COUNTED_AFTER_MS)?;
        let start = earlier(&end, HOUR_MS)?;
        let hour = TimeWindow { start, end };
        let mut volumes = self.untold().await?;
        let trace_id = new_trace_id();
        for volume in self.volumes.volumes(&hour, DAYS, &trace_id).await? {
            volumes.insert(volume.source_id.clone(), volume);
        }
        let mut report = CheckReport::default();
        for volume in volumes.into_values() {
            report.count(self.judge(volume, &hour).await);
        }
        Ok(report)
    }

    /// People must hear of these, even if the source is not known any more.
    async fn untold(&self) -> Result<BTreeMap<SourceId, SourceVolume>, InterfaceError> {
        let changes = volume_changes(&*self.kv).await?.into_iter();
        let untold = changes.filter(|change| !change.is_told);
        Ok(untold
            .map(|change| (change.volume.source_id.clone(), change.volume))
            .collect())
    }

    /// Returns whether it sent a signal.
    async fn judge(&self, volume: SourceVolume, hour: &TimeWindow) -> Result<bool, CheckError> {
        let kv = &*self.kv;
        let key = note_key(&volume.source_id);
        let note = Note::<VolumeChange>::read(kv, &key).await?;
        let facts = VolumeFacts {
            now: unix_ms(&hour.end),
            logs: volume.logs,
            least_logs: LEAST_LOGS,
            factor: FACTOR,
            least_days: u64::from(DAYS),
            pause: PAUSE_MS,
            usual: volume.usual.clone(),
            finding: note.finding.as_ref().map(|change| NotedFinding {
                found_at: unix_ms(&change.window.end),
                is_told: change.is_told,
            }),
        };
        let found = |kind| VolumeChange {
            kind,
            volume,
            window: hour.clone(),
            is_told: false,
        };
        let note = match self.program.ask(&facts).await? {
            VolumeDecision::Nothing => return Ok(false),
            VolumeDecision::Tell => note,
            VolumeDecision::Drop => {
                let change = found(VolumeChangeKind::Drop);
                note.replace(kv, &key, Some(change)).await?
            }
            VolumeDecision::Surge => {
                let change = found(VolumeChangeKind::Surge);
                note.replace(kv, &key, Some(change)).await?
            }
        };
        if let Some(change) = note.finding.clone() {
            let signal = volume_signal(&change);
            if signal.mandatory_alert {
                self.alert(&signal, &change.volume).await?;
            }
            self.outlet.send(&signal).await?;
            let told = VolumeChange {
                is_told: true,
                ..change
            };
            note.replace(kv, &key, Some(told)).await?;
        }
        Ok(true)
    }

    async fn alert(&self, signal: &Signal, volume: &SourceVolume) -> Result<(), InterfaceError> {
        let spending = self.recent_spending().await;
        let spending = spending.inspect_err(|error| {
            tracing::warn!(%error, "an alert about a surge does not say what it costs");
        });
        let alert = surge_alert(signal, volume, spending.ok(), self.clock.now());
        let alert = serde_json::to_string(&alert).expect("an alert is valid JSON");
        self.alerts.send(&alert).await
    }

    async fn recent_spending(&self) -> Result<LogSpending, InterfaceError> {
        let end = self.clock.now();
        let start = earlier(&end, u64::from(DAYS) * 24 * HOUR_MS)?;
        let window = TimeWindow { start, end };
        self.volumes.spending(&window, &new_trace_id()).await
    }
}

/// The newest finding about each source.
pub async fn volume_changes(kv: &dyn Kv) -> Result<Vec<VolumeChange>, InterfaceError> {
    all_records(kv, FINDINGS).await
}

fn note_key(source_id: &SourceId) -> KvKey {
    KvKey {
        partition: FINDINGS.into(),
        sort: source_id.to_string(),
    }
}
