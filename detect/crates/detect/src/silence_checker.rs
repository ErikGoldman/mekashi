use std::sync::Arc;

use serde::{Deserialize, Serialize};
use siem_contracts::decisions::{
    DecisionProgram, NotedSilence, SilenceCheck, SilenceDecision, SilenceFacts,
};
use siem_contracts::interfaces::{Clock, Kv, KvKey};
use siem_contracts::last_arrivals::last_arrivals;
use siem_contracts::settings::all_records;
use siem_contracts::{ExpectedSender, InterfaceError, TimeWindow, Timestamp, kv_keys};

use crate::findings::{CheckError, CheckReport, Note, SignalOutlet, unix_ms};
use crate::known_logs::KnownLogs;
use crate::signals::silence_signal;

const SENDERS_AT_ONCE: usize = 1_000;
const MINUTE_MS: u64 = 60 * 1000;

/// Raises a signal when somebody who should send logs has gone silent. Missing logs trigger nothing by
/// themselves, so something must call [`check`](Self::check) again and again.
///
/// The proved program V13 decides.
pub struct SilenceChecker {
    pub kv: Arc<dyn Kv>,
    pub outlet: SignalOutlet,
    pub clock: Arc<dyn Clock>,
    pub program: Arc<dyn DecisionProgram<SilenceCheck>>,
}

/// From the end of the minute of the last arrival to the time of the check that noticed it. That is when the last of the
/// logs arrived that the check could know.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Silence {
    pub window: TimeWindow,
    /// Its signal was sent.
    pub is_told: bool,
}

#[derive(Clone, Debug, Serialize)]
pub struct WatchedSender {
    pub sender: ExpectedSender,
    pub silence: Option<Silence>,
}

impl SilenceChecker {
    /// Fails only if the expected senders or the arrivals cannot be read. Other failures are in the report.
    pub async fn check(&self) -> Result<CheckReport, InterfaceError> {
        let mut report = CheckReport::default();
        let senders = expected_senders(&*self.kv).await?;
        for senders in senders.chunks(SENDERS_AT_ONCE) {
            // Before the arrivals are read, so that a slow answer makes nobody silent.
            let now = self.clock.now();
            // Also before the arrivals. Otherwise another check could note the end of a silence in between, and this one would
            // find nothing noted and tell of the same silence again.
            let keys: Vec<KvKey> = senders.iter().map(note_key).collect();
            let notes = Note::<Silence>::read_all(&*self.kv, &keys).await?;
            // Before the arrivals too. Otherwise a log could be noted as detected in between, and its arrival would be missed.
            let sources = senders.iter().map(|sender| sender.source_id.clone());
            let known = KnownLogs::read(&*self.kv, sources.collect(), now).await?;
            let arrivals = last_arrivals(&*self.kv, senders).await?;
            for ((sender, note), arrival) in senders.iter().zip(notes).zip(arrivals) {
                let checked = self.check_sender(sender, note, arrival, &known);
                report.count(checked.await);
            }
        }
        Ok(report)
    }

    /// Returns whether it sent a signal.
    async fn check_sender(
        &self,
        sender: &ExpectedSender,
        note: Result<Note<Silence>, InterfaceError>,
        arrival: Option<Timestamp>,
        known: &KnownLogs,
    ) -> Result<bool, CheckError> {
        let key = note_key(sender);
        let kv = &*self.kv;
        let mut note = note?;
        let now = match sender.entity {
            None => known.of_source_until(&sender.source_id)?,
            Some(_) => known.of_machines_until(&sender.source_id)?,
        };
        // They get their whole time again. But a silence that began earlier goes on, and is not told again.
        let open_again = known.open_again_since().cloned();
        let open_again = open_again.filter(|_| note.finding.is_none());
        let heard = [arrival, open_again].into_iter().flatten();
        let last_seen = heard.fold(sender.expected_since.clone(), Ord::max);
        let facts = SilenceFacts {
            now: unix_ms(&now),
            last_seen: unix_ms(&last_seen),
            limit: u64::from(sender.silent_after_minutes) * MINUTE_MS,
            is_retired: sender.is_retired,
            silence: note.finding.as_ref().map(|silence| NotedSilence {
                noticed_at: unix_ms(&silence.window.end),
                is_told: silence.is_told,
            }),
        };
        match self.program.ask(&facts).await? {
            SilenceDecision::GoesOn => {}
            SilenceDecision::NotSilent if note.finding.is_none() => {}
            SilenceDecision::NotSilent => note = note.replace(kv, &key, None).await?,
            SilenceDecision::Begins => {
                let silence = Silence {
                    window: TimeWindow {
                        start: last_seen,
                        end: now,
                    },
                    is_told: false,
                };
                note = note.replace(kv, &key, Some(silence)).await?;
            }
        }
        match note.finding.clone() {
            Some(silence) if !silence.is_told => {
                let signal = silence_signal(sender, &silence.window);
                self.outlet.send(&signal).await?;
                let told = Silence {
                    is_told: true,
                    ..silence
                };
                note.replace(kv, &key, Some(told)).await?;
                Ok(true)
            }
            _ => Ok(false),
        }
    }
}

/// Everybody who should send logs, and whether they are silent.
pub async fn watched_senders(kv: &dyn Kv) -> Result<Vec<WatchedSender>, InterfaceError> {
    let mut watched = Vec::new();
    for sender in expected_senders(kv).await? {
        let note = Note::read(kv, &note_key(&sender)).await?;
        watched.push(WatchedSender {
            sender,
            silence: note.finding,
        });
    }
    Ok(watched)
}

/// One that is damaged is an error, because nobody would notice its silence.
pub(crate) async fn expected_senders(kv: &dyn Kv) -> Result<Vec<ExpectedSender>, InterfaceError> {
    all_records(kv, kv_keys::EXPECTED_SENDERS).await
}

fn note_key(sender: &ExpectedSender) -> KvKey {
    KvKey {
        partition: "silence".into(),
        ..kv_keys::expected_sender(&sender.source_id, sender.entity.as_ref())
    }
}
