use std::collections::BTreeMap;
use std::sync::Arc;

use serde::{Deserialize, Serialize};
use siem_contracts::decisions::{DecisionProgram, LatenessCheck, LatenessDecision, LatenessFacts};
use siem_contracts::identity::sha256;
use siem_contracts::interfaces::{Clock, Kv, KvKey, Queue};
use siem_contracts::settings::{all_records, default_event_times, own_or_global};
use siem_contracts::{
    Alert, AlertKind, EventTimesSetting, Id, InterfaceError, NonEmptyText, Severity, SourceId,
    SourceScope, Timestamp, TraceId, kv_keys,
};

use crate::findings::{CheckError, CheckReport, Note, earlier, new_trace_id, unix_ms};
use crate::inventory::version_1;
use crate::{ArrivalGaps, HourGap, SenderGaps};

const MINUTE_MS: u64 = 60 * 1000;
const HOUR_MS: u64 = 60 * MINUTE_MS;
const DAY_MS: u64 = 24 * HOUR_MS;
/// So that a machine that sends only once a day has enough hours.
const LOOKS_BACK_MS: u64 = 3 * DAY_MS;
const LEAST_HOURS: usize = 3;
/// Gaps that differ by less are about the same.
const STEP_MS: u64 = 10 * MINUTE_MS;
/// The least time between two alerts about one source.
const PAUSE_MS: u64 = DAY_MS;
/// So that the record of a source stays small.
const MOST_LISTED: usize = 500;
const FINDINGS: &str = "late_senders";

/// Finds machines whose newest log is always old when it arrives. A rule that compares machines can miss an attack there,
/// and a rule that looks at the last minutes sees nothing at all.
///
/// A machine that was offline is late too, but it catches up, so it is not flagged. The proved program V43 decides.
/// Something must call [`check`](Self::check) again and again.
pub struct LatenessChecker {
    pub kv: Arc<dyn Kv>,
    pub gaps: Arc<dyn ArrivalGaps>,
    /// Receives an [`Alert`] for each source with new findings. Read by Console.
    pub alerts: Arc<dyn Queue>,
    pub clock: Arc<dyn Clock>,
    pub program: Arc<dyn DecisionProgram<LatenessCheck>>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LateKind {
    SameGap,
    FallsBehind,
    Varies,
}

/// A machine that is never up to date.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LateSender {
    /// None if this is true of the whole source.
    pub machine: Option<NonEmptyText>,
    pub kind: LateKind,
    /// How old its newest log was at best and at worst, in milliseconds.
    pub least_gap_ms: u64,
    pub most_gap_ms: u64,
    pub noticed_at: Timestamp,
}

/// Those of one source. One record holds all of them, so that two checks at once cannot mix their findings.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct LateSenders {
    pub source_id: SourceId,
    pub late: Vec<LateSender>,
    /// How many there are beside those in `late`.
    pub more: u64,
    /// What people were told last, or must be told.
    pub alert: Option<Alert>,
    pub is_told: bool,
}

impl LatenessChecker {
    /// Fails only if the gaps or the earlier findings cannot be read. Other failures are in the report.
    pub async fn check(&self) -> Result<CheckReport, InterfaceError> {
        let kv = &*self.kv;
        let now = self.clock.now();
        let settings: Vec<EventTimesSetting> = all_records(kv, kv_keys::EVENT_TIMES).await?;
        let since = earlier(&now, LOOKS_BACK_MS)?;
        // An older event would not have been accepted.
        let oldest_event = earlier(&since, most_hours_late(&settings) * HOUR_MS)?;
        let trace_id = new_trace_id();
        let gaps = self.gaps.gaps(&since, &oldest_event, &trace_id).await?;

        let mut by_source: BTreeMap<SourceId, Vec<SenderGaps>> = BTreeMap::new();
        // So that nobody stays flagged who sends nothing any more.
        for known in late_senders(kv).await? {
            by_source.insert(known.source_id, Vec::new());
        }
        for sender in gaps {
            let of_source = by_source.entry(sender.source_id.clone()).or_default();
            of_source.push(sender);
        }
        let mut report = CheckReport::default();
        for (source_id, senders) in by_source {
            let look = Look {
                limit_ms: current_within_ms(&settings, &source_id),
                source_id,
                now: now.clone(),
            };
            report.count(self.check_source(&look, senders).await);
        }
        Ok(report)
    }

    /// Returns whether it sent an alert.
    async fn check_source(
        &self,
        look: &Look,
        senders: Vec<SenderGaps>,
    ) -> Result<bool, CheckError> {
        let kv = &*self.kv;
        let key = note_key(&look.source_id);
        let note = Note::<LateSenders>::read(kv, &key).await?;
        let known = note.finding.as_ref();
        let late = self.late_among(look, senders, known).await?;
        let found = look.combine(known, late);
        if found.late.is_empty() && known.is_none() {
            return Ok(false);
        }
        let note = match known == Some(&found) {
            true => note,
            false => note.replace(kv, &key, Some(found.clone())).await?,
        };
        let Some(alert) = found.alert.as_ref().filter(|_| !found.is_told) else {
            return Ok(false);
        };
        let message = serde_json::to_string(alert).expect("an alert is valid JSON");
        self.alerts.send(&message).await?;
        let told = LateSenders {
            is_told: true,
            ..found
        };
        note.replace(kv, &key, Some(told)).await?;
        Ok(true)
    }

    /// If the source as a whole is never up to date, then none of its machines is, and there is one thing to repair.
    async fn late_among(
        &self,
        look: &Look,
        senders: Vec<SenderGaps>,
        known: Option<&LateSenders>,
    ) -> Result<Vec<LateSender>, CheckError> {
        let (source, machines): (Vec<_>, Vec<_>) =
            senders.into_iter().partition(|it| it.machine.is_none());
        let mut late = Vec::new();
        for group in [source, machines] {
            for sender in group {
                let before = known.and_then(|known| known.about(&sender.machine));
                late.extend(self.judge(look, sender, before).await?);
            }
            if !late.is_empty() {
                break;
            }
        }
        Ok(late)
    }

    async fn judge(
        &self,
        look: &Look,
        sender: SenderGaps,
        before: Option<&LateSender>,
    ) -> Result<Option<LateSender>, CheckError> {
        let gaps = newest_gaps(&sender.hours, &look.now);
        let facts = LatenessFacts {
            limit: look.limit_ms,
            least_hours: LEAST_HOURS as u64,
            step: STEP_MS,
            gaps: gaps.clone(),
        };
        let kind = match self.program.ask(&facts).await? {
            LatenessDecision::IsCurrent => return Ok(None),
            // One that sends in batches looks like this now and then, so what is known about it stays.
            LatenessDecision::TooEarly | LatenessDecision::CatchesUp => {
                return Ok(before.cloned());
            }
            LatenessDecision::SameGap => LateKind::SameGap,
            LatenessDecision::FallsBehind => LateKind::FallsBehind,
            LatenessDecision::Varies => LateKind::Varies,
        };
        let found = LateSender {
            machine: sender.machine,
            kind,
            least_gap_ms: gaps.iter().copied().min().unwrap_or(0),
            most_gap_ms: gaps.iter().copied().max().unwrap_or(0),
            noticed_at: before
                .map_or(&look.now, |before| &before.noticed_at)
                .clone(),
        };
        Ok(Some(match before {
            Some(before) if before.is_like(&found) => before.clone(),
            _ => found,
        }))
    }
}

/// At one source.
struct Look {
    source_id: SourceId,
    limit_ms: u64,
    now: Timestamp,
}

impl Look {
    fn combine(&self, known: Option<&LateSenders>, mut late: Vec<LateSender>) -> LateSenders {
        // Those who are known stay in the list.
        late.sort_by(|a, b| (&a.noticed_at, &a.machine).cmp(&(&b.noticed_at, &b.machine)));
        let more = late.len().saturating_sub(MOST_LISTED) as u64;
        let last_alert = known.and_then(|known| known.alert.as_ref());
        let last_told_at = last_alert.map(|alert| &alert.created_at);
        let is_news = |sender: &LateSender| last_told_at.is_none_or(|at| sender.noticed_at > *at);
        let news = late.iter().filter(|sender| is_news(sender)).count();
        let is_old_enough = last_told_at
            .is_none_or(|at| unix_ms(&self.now) >= unix_ms(at).saturating_add(PAUSE_MS));
        let is_waiting = known.is_some_and(|known| known.alert.is_some() && !known.is_told);
        let (alert, is_told) = if news > 0 && is_old_enough && !is_waiting {
            (Some(self.alert(&late, news)), false)
        } else {
            (last_alert.cloned(), !is_waiting)
        };
        late.truncate(MOST_LISTED);
        LateSenders {
            source_id: self.source_id.clone(),
            late,
            more,
            alert,
            is_told,
        }
    }

    /// One for the whole source, because one mistake often makes many machines late. Alerts leave the system, so it
    /// names no machine.
    fn alert(&self, late: &[LateSender], news: usize) -> Alert {
        let source = self.source_id.as_str();
        let minutes = self.limit_ms / MINUTE_MS;
        let who = match late {
            [LateSender { machine: None, .. }] => {
                format!("No machine of {source} is ever up to date.")
            }
            _ => format!("Machines of {source} that are found to be never up to date: {news}."),
        };
        let identity = ["late senders", source, self.now.as_str()].join("\n");
        let digest = sha256(identity.as_bytes());
        Alert {
            schema_version: version_1(),
            trace_id: TraceId::try_from(&digest[..32]).expect("hex digits"),
            alert_id: Id::try_from(digest.as_str()).expect("hex digits"),
            kind: AlertKind::LateSenders,
            severity: Severity::Low,
            title: to_text(format!("Logs of {source} always come late")),
            body: to_text(format!(
                "{who} Even their newest logs are older than {minutes} minutes when they arrive. Rules can miss an \
                 attack there. The page shows the machines and the likely cause."
            )),
            link: None,
            created_at: self.now.clone(),
        }
    }
}

impl LateSenders {
    fn about(&self, machine: &Option<NonEmptyText>) -> Option<&LateSender> {
        self.late.iter().find(|it| it.machine == *machine)
    }
}

impl LateSender {
    /// Then there is no need to write it again.
    fn is_like(&self, newer: &Self) -> bool {
        self.kind == newer.kind
            && self.least_gap_ms.abs_diff(newer.least_gap_ms) < STEP_MS
            && self.most_gap_ms.abs_diff(newer.most_gap_ms) < STEP_MS
    }

    /// What a person should look at first.
    pub fn likely_cause(&self) -> &'static str {
        match self.kind {
            LateKind::SameGap if is_time_zone(self.least_gap_ms) => {
                "The gap is always the same and as large as a difference between time zones. The machine, or the parser, \
                 likely has the wrong time zone."
            }
            LateKind::SameGap => {
                "The gap is always the same. The clock of the machine is likely wrong, or something on the way waits \
                 before it sends."
            }
            LateKind::FallsBehind => {
                "The gap grows. The machine writes logs faster than it sends them, so it will never catch up."
            }
            LateKind::Varies => {
                "The gap changes. The machine likely collects its logs and sends them later."
            }
        }
    }
}

/// Time zones are apart by whole quarters of an hour. The delay on the way adds a little.
fn is_time_zone(gap_ms: u64) -> bool {
    const QUARTER_MS: u64 = 15 * MINUTE_MS;
    const DELAY_MS: u64 = 3 * MINUTE_MS;
    const FURTHEST_MS: u64 = 26 * HOUR_MS;
    gap_ms % QUARTER_MS < DELAY_MS && gap_ms <= FURTHEST_MS + DELAY_MS
}

/// Those of the last day if they are enough. So a machine that turns late is found within a day.
fn newest_gaps(hours: &[HourGap], now: &Timestamp) -> Vec<u64> {
    let day_ago = unix_ms(now).saturating_sub(DAY_MS);
    let first_of_day = hours.partition_point(|it| it.hour_unix_ms < day_ago);
    let newest = match &hours[first_of_day..] {
        day if day.len() >= LEAST_HOURS => day,
        _ => hours,
    };
    newest.iter().map(|it| it.gap_ms).collect()
}

fn most_hours_late(settings: &[EventTimesSetting]) -> u64 {
    let default = default_event_times();
    let hours = settings.iter().chain([&default]);
    let hours = hours.map(|setting| u64::from(setting.max_hours_late));
    hours.max().expect("the default is among them")
}

fn current_within_ms(settings: &[EventTimesSetting], source_id: &SourceId) -> u64 {
    let own = SourceScope::Source(source_id.clone());
    let setting = own_or_global(settings, |it| &it.scope, &own).cloned();
    let setting = setting.unwrap_or_else(default_event_times);
    u64::from(setting.current_within_minutes) * MINUTE_MS
}

fn to_text(text: String) -> NonEmptyText {
    text.try_into().expect("it is not empty")
}

/// Everybody who is never up to date, by source. A source can have an entry without anybody in it.
pub async fn late_senders(kv: &dyn Kv) -> Result<Vec<LateSenders>, InterfaceError> {
    all_records(kv, FINDINGS).await
}

fn note_key(source_id: &SourceId) -> KvKey {
    KvKey {
        partition: FINDINGS.into(),
        sort: source_id.to_string(),
    }
}
