use std::collections::BTreeMap;
use std::sync::Arc;

use serde::{Deserialize, Serialize};
use siem_contracts::decisions::{
    DecisionProgram, NotedFinding, SlowAttackDecision, SlowAttackFacts, SlowAttackRule,
};
use siem_contracts::interfaces::{Clock, Kv, KvKey};
use siem_contracts::kv_keys::text_in_key;
use siem_contracts::settings::{all_records, is_common};
use siem_contracts::{Entity, InterfaceError, SourceId, TimeWindow};

use crate::findings::{
    CheckError, CheckReport, Note, SignalOutlet, earlier, new_trace_id, unix_ms,
};
use crate::signals::slow_attack_signal;
use crate::{EnoughSignals, WeakSignals};

const DAY_MS: u64 = 24 * 60 * 60 * 1000;
const LOOKS_BACK_MS: u64 = 30 * DAY_MS;
const PAUSE_MS: u64 = 7 * DAY_MS;
const ENOUGH: EnoughSignals = EnoughSignals {
    signals: 5,
    rules: 3,
};
const FINDINGS: &str = "slow_attack";

/// Raises a signal about an entity with many weak signals over the last 30 days. An attacker who takes weeks
/// stays below every other limit, because those look at minutes or hours.
///
/// The proved program V36 decides. Something must call [`look`](Self::look) once a day.
pub struct SlowAttackFinder {
    pub kv: Arc<dyn Kv>,
    pub weak_signals: Arc<dyn WeakSignals>,
    pub outlet: SignalOutlet,
    pub clock: Arc<dyn Clock>,
    pub program: Arc<dyn DecisionProgram<SlowAttackRule>>,
}

/// The newest finding about an entity.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SlowAttack {
    pub entity: Entity,
    /// Ends when it was found.
    pub window: TimeWindow,
    pub signals: u64,
    pub rules: u64,
    /// Of the newest weak signal.
    pub source_id: SourceId,
    /// Its signal was sent.
    pub is_told: bool,
}

/// An entity with weak signals.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Suspect {
    pub entity: Entity,
    pub signals: u64,
    pub rules: u64,
    /// Of the newest signal.
    pub source_id: SourceId,
}

impl SlowAttackFinder {
    /// Fails only if the weak signals or the earlier findings cannot be read. Other failures are in the report.
    pub async fn look(&self) -> Result<CheckReport, InterfaceError> {
        let end = self.clock.now();
        let start = earlier(&end, LOOKS_BACK_MS)?;
        let window = TimeWindow { start, end };
        let mut suspects = self.untold().await?;
        let trace_id = new_trace_id();
        for suspect in self
            .weak_signals
            .suspects(&window, ENOUGH, &trace_id)
            .await?
        {
            suspects.insert(note_key(&suspect.entity).sort, suspect);
        }
        let mut report = CheckReport::default();
        for suspect in suspects.into_values() {
            report.count(self.judge(suspect, &window).await);
        }
        Ok(report)
    }

    /// People must hear of these, even if the signals are too old by now.
    async fn untold(&self) -> Result<BTreeMap<String, Suspect>, InterfaceError> {
        let findings = slow_attacks(&*self.kv).await?.into_iter();
        let untold = findings.filter(|finding| !finding.is_told).map(|finding| {
            let suspect = Suspect {
                entity: finding.entity,
                signals: 0,
                rules: 0,
                source_id: finding.source_id,
            };
            (note_key(&suspect.entity).sort, suspect)
        });
        Ok(untold.collect())
    }

    /// Returns whether it sent a signal.
    async fn judge(&self, suspect: Suspect, window: &TimeWindow) -> Result<bool, CheckError> {
        let kv = &*self.kv;
        let Suspect {
            entity,
            signals,
            rules,
            source_id,
        } = suspect;
        let key = note_key(&entity);
        let note = Note::<SlowAttack>::read(kv, &key).await?;
        let facts = SlowAttackFacts {
            now: unix_ms(&window.end),
            signals,
            least_signals: ENOUGH.signals,
            rules,
            least_rules: ENOUGH.rules,
            pause: PAUSE_MS,
            is_common: is_common(kv, &entity.type_, &entity.value).await?,
            finding: note.finding.as_ref().map(|finding| NotedFinding {
                found_at: unix_ms(&finding.window.end),
                is_told: finding.is_told,
            }),
        };
        let note = match self.program.ask(&facts).await? {
            SlowAttackDecision::Nothing => return Ok(false),
            SlowAttackDecision::Tell => note,
            SlowAttackDecision::Found => {
                let finding = SlowAttack {
                    entity,
                    window: window.clone(),
                    signals,
                    rules,
                    source_id,
                    is_told: false,
                };
                note.replace(kv, &key, Some(finding)).await?
            }
        };
        if let Some(finding) = note.finding.clone() {
            self.outlet.send(&slow_attack_signal(&finding)).await?;
            let told = SlowAttack {
                is_told: true,
                ..finding
            };
            note.replace(kv, &key, Some(told)).await?;
        }
        Ok(true)
    }
}

/// The newest finding about each entity.
pub async fn slow_attacks(kv: &dyn Kv) -> Result<Vec<SlowAttack>, InterfaceError> {
    all_records(kv, FINDINGS).await
}

fn note_key(entity: &Entity) -> KvKey {
    KvKey {
        partition: FINDINGS.into(),
        sort: format!("{}/{}", entity.type_.as_str(), text_in_key(&entity.value)),
    }
}
