use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use futures::future::try_join_all;
use serde::{Deserialize, Serialize};
use siem_contracts::interfaces::{Clock, Kv, KvKey};
use siem_contracts::kv_keys::text_in_key;
use siem_contracts::settings::{all_records, improve_record};
use siem_contracts::{Event, NonEmptyText, Result, SourceId, Timestamp};

use crate::findings::{earlier, unix_ms};
use crate::inventory::LONGEST_NAME;

const MINUTE_MS: u64 = 60 * 1000;
const HOUR_MS: u64 = 60 * MINUTE_MS;
/// For so long it is known how late the logs of a machine were. So one that sends only once a day has enough hours.
pub(crate) const KEEP_MS: u64 = 3 * 24 * HOUR_MS;
/// Whoever writes logs chooses the names in them, and each new one is a record.
const MOST_MACHINES_OF_A_FILE: usize = 1_000;
const WRITES_AT_ONCE: usize = 20;
/// Has a record for each source, and `arrival_gaps/<source>` one for each of its machines.
const GAPS: &str = "arrival_gaps";

/// How old the newest log of an hour was when it arrived.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HourGap {
    pub hour_unix_ms: u64,
    /// 0 if the clock of the machine is ahead.
    pub gap_ms: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SenderGaps {
    pub source_id: SourceId,
    /// None for all logs of the source together, also those that name no machine.
    pub machine: Option<NonEmptyText>,
    /// The hours in which something arrived, the oldest first.
    pub hours: Vec<HourGap>,
}

#[async_trait]
pub trait ArrivalGaps: Send + Sync {
    /// Of every machine and every source with logs that arrived `since` then, which is at most three days ago.
    async fn gaps(&self, since: &Timestamp) -> Result<Vec<SenderGaps>>;
}

/// Notes the gaps when logs arrive, so nobody has to read the stored events for them. A machine costs one write an hour, and
/// another one whenever a newer log comes.
pub struct NotedGaps {
    kv: Arc<dyn Kv>,
    clock: Arc<dyn Clock>,
    /// What this process knows to be noted.
    newest: Mutex<NewestHour>,
}

/// Only one hour, because a source can have very many machines.
#[derive(Default)]
struct NewestHour {
    hour_unix_ms: u64,
    gaps: HashMap<KvKey, u64>,
}

type Sender = (SourceId, Option<NonEmptyText>);

impl NotedGaps {
    pub fn new(kv: Arc<dyn Kv>, clock: Arc<dyn Clock>) -> Self {
        Self {
            kv,
            clock,
            newest: Mutex::default(),
        }
    }

    /// Once more changes nothing.
    pub(crate) async fn note(&self, events: &[Event]) -> Result<()> {
        let now = self.clock.now();
        let oldest = unix_ms(&earlier(&now, KEEP_MS)?);
        let gaps = smallest_gaps(events, oldest);
        let gaps: Vec<(&Sender, HourGap)> = gaps
            .iter()
            .map(|((sender, hour_unix_ms), gap_ms)| {
                let gap = HourGap {
                    hour_unix_ms: *hour_unix_ms,
                    gap_ms: *gap_ms,
                };
                (sender, gap)
            })
            .collect();
        for some in gaps.chunks(WRITES_AT_ONCE) {
            let writes = some
                .iter()
                .map(|(sender, gap)| self.note_one(sender, *gap, oldest));
            try_join_all(writes).await?;
        }
        Ok(())
    }

    async fn note_one(&self, sender: &Sender, gap: HourGap, oldest: u64) -> Result<()> {
        let (source_id, machine) = sender;
        let key = key(source_id, machine.as_ref());
        if self.newest().has(&key, gap) {
            return Ok(());
        }
        improve_record(&*self.kv, &key, |known: Option<&SenderGaps>| {
            let hours = known.map_or(&[][..], |known| &known.hours);
            let hours = with_gap(hours, gap, oldest)?;
            let expires_at = expiry(&hours);
            let gaps = SenderGaps {
                source_id: source_id.clone(),
                machine: machine.clone(),
                hours,
            };
            Some((gaps, expires_at))
        })
        .await?;
        self.newest().add(key, gap);
        Ok(())
    }

    fn newest(&self) -> std::sync::MutexGuard<'_, NewestHour> {
        self.newest.lock().expect("nobody panics with it")
    }
}

impl NewestHour {
    fn has(&self, key: &KvKey, gap: HourGap) -> bool {
        let known = self
            .gaps
            .get(key)
            .filter(|_| self.hour_unix_ms == gap.hour_unix_ms);
        known.is_some_and(|known| *known <= gap.gap_ms)
    }

    fn add(&mut self, key: KvKey, gap: HourGap) {
        if gap.hour_unix_ms > self.hour_unix_ms {
            self.hour_unix_ms = gap.hour_unix_ms;
            self.gaps.clear();
        }
        if gap.hour_unix_ms == self.hour_unix_ms {
            let known = self.gaps.entry(key).or_insert(gap.gap_ms);
            *known = gap.gap_ms.min(*known);
        }
    }
}

#[async_trait]
impl ArrivalGaps for NotedGaps {
    async fn gaps(&self, since: &Timestamp) -> Result<Vec<SenderGaps>> {
        let kv = &*self.kv;
        let mut all: Vec<SenderGaps> = all_records(kv, GAPS).await?;
        for source in all.clone() {
            all.extend(all_records::<SenderGaps>(kv, &machines_of(&source.source_id)).await?);
        }
        let since = hour_of(unix_ms(since));
        for sender in &mut all {
            sender.hours.retain(|hour| hour.hour_unix_ms >= since);
        }
        all.retain(|sender| !sender.hours.is_empty());
        Ok(all)
    }
}

/// The smallest gap of each sender in each hour, in whole minutes. Logs that arrived before `oldest` are left out. They
/// are there when a new parser reads old files again.
fn smallest_gaps(events: &[Event], oldest: u64) -> HashMap<(Sender, u64), u64> {
    let mut gaps: HashMap<(Sender, u64), u64> = HashMap::new();
    let mut left_out = 0;
    for event in events {
        let arrival = unix_ms(&event.received_at);
        if arrival < oldest {
            continue;
        }
        let gap = arrival.saturating_sub(unix_ms(&written_at(event)));
        let gap = gap / MINUTE_MS * MINUTE_MS;
        let mut note = |machine| {
            let sender = (event.source_id.clone(), machine);
            let place = (sender, hour_of(arrival));
            if gaps.len() >= MOST_MACHINES_OF_A_FILE && !gaps.contains_key(&place) {
                left_out += 1;
                return;
            }
            let known = gaps.entry(place).or_insert(gap);
            *known = gap.min(*known);
        };
        note(None);
        if let Some(machine) = machine(event) {
            note(Some(machine));
        }
    }
    if left_out > 0 {
        let source_id = events.first().map(|event| event.source_id.as_str());
        tracing::error!(
            source_id,
            left_out,
            "alarm: a file names too many machines to note how late all are"
        );
    }
    gaps
}

/// The time in the log, also if the event has the time of arrival instead.
fn written_at(event: &Event) -> Timestamp {
    let original = event.ocsf.metadata.extra.get("original_time");
    let original = original.and_then(|time| Timestamp::read(time.as_str()?).ok());
    original
        .filter(|_| event.event_time == event.received_at)
        .unwrap_or_else(|| event.event_time.clone())
}

/// In lowercase, because two parsers can write one name differently.
fn machine(event: &Event) -> Option<NonEmptyText> {
    let name = event.ocsf.extra.get("device")?.get("hostname")?.as_str()?;
    let name = name.trim().to_lowercase();
    name.parse().ok().filter(|_| name.len() <= LONGEST_NAME)
}

/// None if nothing changes.
fn with_gap(hours: &[HourGap], gap: HourGap, oldest: u64) -> Option<Vec<HourGap>> {
    let is_same_hour = |hour: &&HourGap| hour.hour_unix_ms == gap.hour_unix_ms;
    if hours
        .iter()
        .find(is_same_hour)
        .is_some_and(|known| known.gap_ms <= gap.gap_ms)
    {
        return None;
    }
    let others = hours.iter().filter(|hour| !is_same_hour(hour));
    let mut hours: Vec<HourGap> = others.copied().chain([gap]).collect();
    hours.retain(|hour| hour.hour_unix_ms >= hour_of(oldest));
    hours.sort_by_key(|hour| hour.hour_unix_ms);
    Some(hours)
}

/// When nobody asks for the newest hour any more.
fn expiry(hours: &[HourGap]) -> Option<Timestamp> {
    let newest = hours.last()?.hour_unix_ms;
    let expires_at = i64::try_from(newest + HOUR_MS + KEEP_MS).ok()?;
    Timestamp::from_unix_ms(expires_at).ok()
}

fn hour_of(unix_ms: u64) -> u64 {
    unix_ms / HOUR_MS * HOUR_MS
}

fn key(source_id: &SourceId, machine: Option<&NonEmptyText>) -> KvKey {
    match machine {
        None => KvKey {
            partition: GAPS.into(),
            sort: source_id.to_string(),
        },
        Some(machine) => KvKey {
            partition: machines_of(source_id),
            sort: text_in_key(machine),
        },
    }
}

fn machines_of(source_id: &SourceId) -> String {
    format!("{GAPS}/{}", source_id.as_str())
}

#[cfg(feature = "testing")]
#[async_trait]
impl<T: ArrivalGaps> ArrivalGaps for siem_contracts::testing::Faulty<T> {
    async fn gaps(&self, since: &Timestamp) -> Result<Vec<SenderGaps>> {
        let work = self.inner().gaps(since);
        self.faults.around("events.gaps", work).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const fn gap(hour: u64, minutes: u64) -> HourGap {
        HourGap {
            hour_unix_ms: hour * HOUR_MS,
            gap_ms: minutes * MINUTE_MS,
        }
    }

    #[test]
    fn an_hour_keeps_its_smallest_gap_and_old_hours_go() {
        let known = [gap(1, 5), gap(3, 5)];
        let with = |new| with_gap(&known, new, HOUR_MS + 1);
        assert_eq!(with(gap(3, 5)), None);
        assert_eq!(with(gap(3, 6)), None);
        assert_eq!(with(gap(3, 4)), Some(vec![gap(1, 5), gap(3, 4)]));
        assert_eq!(with(gap(2, 9)), Some(vec![gap(1, 5), gap(2, 9), gap(3, 5)]));
        let a_day_later = with_gap(&known, gap(4, 0), 2 * HOUR_MS);
        assert_eq!(a_day_later, Some(vec![gap(3, 5), gap(4, 0)]));
    }

    #[test]
    fn what_is_noted_is_not_noted_again() {
        let [one, other] = ["one", "other"].map(|sort| KvKey {
            partition: "p".to_owned(),
            sort: sort.to_owned(),
        });
        let mut newest = NewestHour::default();
        newest.add(one.clone(), gap(5, 10));
        assert!(newest.has(&one, gap(5, 10)) && newest.has(&one, gap(5, 11)));
        assert!(!newest.has(&one, gap(5, 9)) && !newest.has(&other, gap(5, 10)));
        assert!(!newest.has(&one, gap(6, 10)) && !newest.has(&one, gap(4, 10)));
        newest.add(other, gap(6, 0));
        assert!(!newest.has(&one, gap(5, 10)));
        // One that is older changes nothing that is known.
        newest.add(one.clone(), gap(5, 0));
        assert!(!newest.has(&one, gap(5, 0)));
    }
}
