//! How far the logs of each source have come. Each step notes it, so that nobody takes a machine for silent whose logs are
//! still on their way.
//!
//! The notes only have the newest log of a step. So they do not show a log that waits for another try while later ones of the
//! same source and part pass it.

use std::sync::Arc;

use serde::{Deserialize, Serialize};

use crate::interfaces::{Clock, Kv, KvKey};
use crate::noted_minutes::{MINUTE_MS, NotedMinutes, end_of_minute, later};
use crate::settings::{improve_record, read_record};
use crate::table_parts::{PartNumber, PerPart};
use crate::{Result, SourceId, Timestamp, kv_keys};

/// No queue keeps a message for longer. Without an end, one log that never arrives would hold up its source for ever.
const KEEP_FOR_MS: i64 = 14 * 24 * 60 * MINUTE_MS;

const SOURCES_PER_PAGE: usize = 1_000;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Step {
    /// The endpoint has it.
    Received,
    /// It is in a raw file, and later stages heard of that.
    Bundled(PartNumber),
    /// The detector is finished with it, and noted the arrivals of its machines. Also if no parser understood it.
    Detected(PartNumber),
}

/// The newest log that a step is finished with.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Reached {
    pub received_at: Timestamp,
    /// When the step was finished with it.
    pub at: Timestamp,
}

/// Notes the first log of each minute. So each process makes at most one write a minute for a source, a step and a part.
pub struct Progress {
    kv: Arc<dyn Kv>,
    clock: Arc<dyn Clock>,
    noted: NotedMinutes,
}

impl Progress {
    pub fn new(kv: Arc<dyn Kv>, clock: Arc<dyn Clock>) -> Self {
        Self {
            kv,
            clock,
            noted: NotedMinutes::default(),
        }
    }

    /// It never moves back.
    pub async fn note(
        &self,
        source_id: &SourceId,
        step: Step,
        received_at: &Timestamp,
    ) -> Result<()> {
        let key = kv_keys::progress(source_id, step);
        let minute = end_of_minute(received_at)?;
        if self.noted.have(&key, &minute) {
            return Ok(());
        }
        let now = self.clock.now();
        let expires_at = later(&now, KEEP_FOR_MS)?;
        let reached = Reached {
            received_at: received_at.clone(),
            at: now,
        };
        let further = |known: Option<&Reached>| {
            known
                .is_none_or(|known| is_behind(Some(known), &reached))
                .then(|| (reached.clone(), Some(expires_at.clone())))
        };
        improve_record(&*self.kv, &key, further).await?;
        self.noted.add(key, minute);
        Ok(())
    }
}

/// What the steps noted of one source.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct SourceProgress {
    pub received: Option<Reached>,
    pub bundled: PerPart<Option<Reached>>,
    pub detected: PerPart<Option<Reached>>,
}

impl SourceProgress {
    /// All logs that arrived before this are in raw files. At most `now`.
    pub fn bundled_until(&self, now: &Timestamp) -> Timestamp {
        complete_until(self.received.as_ref(), newest(&self.bundled), now)
    }

    /// The detector is finished with all logs that arrived before this. At most `now`.
    pub fn detected_until(&self, now: &Timestamp) -> Timestamp {
        let parts = self.bundled.iter().map(|(part, bundled)| {
            complete_until(bundled.as_ref(), self.detected.of(part).as_ref(), now)
        });
        let least = parts.min().expect("there is a part");
        least.min(self.bundled_until(now))
    }

    /// The first log of the newest minute, and when it was in a raw file, if that is known.
    pub fn newest_detected(&self) -> Option<(&Reached, Option<&Timestamp>)> {
        let detected = newest(&self.detected)?;
        let notes = self.bundled.iter().filter_map(|(_, note)| note.as_ref());
        let mut same = notes.filter(|note| note.received_at == detected.received_at);
        Some((detected, same.next().map(|note| &note.at)))
    }
}

/// Whether another source than this one got a log since then.
pub async fn do_others_send(kv: &dyn Kv, own: &SourceId, since: &Timestamp) -> Result<bool> {
    let mut page = None;
    loop {
        let found = kv.query(
            kv_keys::NEWEST_RECEIVED,
            "",
            page.as_deref(),
            SOURCES_PER_PAGE,
        );
        let found = found.await?;
        for record in &found.records {
            let newest: Reached = read_record(record)?;
            if record.key.sort != own.as_str() && newest.received_at >= *since {
                return Ok(true);
            }
        }
        page = found.next_page;
        if page.is_none() {
            return Ok(false);
        }
    }
}

/// In the order of the sources. Whoever also reads the last arrivals has to do that afterwards, because a step notes them
/// first.
pub async fn progress_of(kv: &dyn Kv, sources: &[SourceId]) -> Result<Vec<SourceProgress>> {
    let keys: Vec<KvKey> = sources
        .iter()
        .flat_map(|source_id| all_steps().map(|step| kv_keys::progress(source_id, step)))
        .collect();
    let notes = kv.batch_get(&keys).await?;
    let notes: Vec<Option<Reached>> = notes
        .iter()
        .map(|note| note.as_ref().map(read_record).transpose())
        .collect::<Result<_>>()?;
    Ok(notes.chunks(all_steps().count()).map(from_notes).collect())
}

fn all_steps() -> impl Iterator<Item = Step> {
    [Step::Received]
        .into_iter()
        .chain(PartNumber::all().map(Step::Bundled))
        .chain(PartNumber::all().map(Step::Detected))
}

fn from_notes(notes: &[Option<Reached>]) -> SourceProgress {
    let mut progress = SourceProgress::default();
    for (step, note) in all_steps().zip(notes) {
        let place = match step {
            Step::Received => &mut progress.received,
            Step::Bundled(part) => progress.bundled.of_mut(part),
            Step::Detected(part) => progress.detected.of_mut(part),
        };
        place.clone_from(note);
    }
    progress
}

fn newest(parts: &PerPart<Option<Reached>>) -> Option<&Reached> {
    let notes = parts.iter().filter_map(|(_, note)| note.as_ref());
    notes.max_by_key(|note| &note.received_at)
}

/// Everything before this has come from the step `ahead` to the one after it.
fn complete_until(ahead: Option<&Reached>, behind: Option<&Reached>, now: &Timestamp) -> Timestamp {
    match (ahead, behind) {
        (Some(ahead), behind) if is_behind(behind, ahead) => {
            // Another log of the same minute can still be on its way.
            let minute = behind.map(|it| start_of_minute(&it.received_at));
            minute.unwrap_or_else(the_beginning).min(now.clone())
        }
        _ => now.clone(),
    }
}

/// Within a minute nobody knows, because a step notes only the first log of it.
fn is_behind(reached: Option<&Reached>, ahead: &Reached) -> bool {
    reached.is_none_or(|it| start_of_minute(&it.received_at) < start_of_minute(&ahead.received_at))
}

fn start_of_minute(time: &Timestamp) -> Timestamp {
    end_of_minute(time)
        .and_then(|end| later(&end, -MINUTE_MS))
        .expect("the endpoint's clock wrote it")
}

fn the_beginning() -> Timestamp {
    Timestamp::from_unix_ms(0).expect("1970 has four digits")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::table_parts::FIRST_PART;
    use crate::testing::{ManualClock, MemoryKv};

    const NOW: &str = "12:00:30.000";

    struct World {
        clock: Arc<ManualClock>,
        kv: Arc<MemoryKv>,
    }

    fn time(time: &str) -> Timestamp {
        format!("2026-01-15T{time}Z").parse().unwrap()
    }

    fn syslog() -> SourceId {
        "syslog".parse().unwrap()
    }

    impl World {
        fn new() -> Self {
            let clock = Arc::new(ManualClock::starting_at(&time(NOW)));
            let kv = Arc::new(MemoryKv::new(clock.clone()));
            Self { clock, kv }
        }

        async fn note(&self, step: Step, received_at: &str) {
            // A process that starts again knows nothing of what it noted.
            let progress = Progress::new(self.kv.clone(), self.clock.clone());
            let noted = progress.note(&syslog(), step, &time(received_at)).await;
            noted.unwrap();
        }

        async fn read(&self) -> SourceProgress {
            progress_of(&*self.kv, &[syslog()]).await.unwrap().remove(0)
        }

        async fn until(&self) -> [Timestamp; 2] {
            let (progress, now) = (self.read().await, self.clock.now());
            [progress.bundled_until(&now), progress.detected_until(&now)]
        }
    }

    #[tokio::test]
    async fn an_idle_source_is_complete() {
        let world = World::new();
        assert_eq!(world.until().await, [time(NOW), time(NOW)]);
        for step in [
            Step::Received,
            Step::Bundled(FIRST_PART),
            Step::Detected(FIRST_PART),
        ] {
            world.note(step, "09:10:20.000").await;
        }
        assert_eq!(world.until().await, [time(NOW), time(NOW)]);
    }

    #[tokio::test]
    async fn each_step_that_is_behind_holds_up_those_after_it() {
        let world = World::new();
        for step in [
            Step::Received,
            Step::Bundled(FIRST_PART),
            Step::Detected(FIRST_PART),
        ] {
            world.note(step, "09:10:20.000").await;
        }
        world.note(Step::Received, "11:00:00.000").await;
        let old = time("09:10:00.000");
        assert_eq!(world.until().await, [old.clone(), old.clone()]);
        world.note(Step::Bundled(FIRST_PART), "11:00:00.000").await;
        assert_eq!(world.until().await, [time(NOW), old]);
        world.note(Step::Detected(FIRST_PART), "11:00:00.000").await;
        assert_eq!(world.until().await, [time(NOW), time(NOW)]);
    }

    #[tokio::test]
    async fn one_part_that_is_behind_is_enough() {
        let world = World::new();
        let other_part = PartNumber::all().last().unwrap();
        for part in [FIRST_PART, other_part] {
            world.note(Step::Bundled(part), "11:00:20.000").await;
            world.note(Step::Detected(part), "11:00:20.000").await;
        }
        world.note(Step::Bundled(other_part), "11:30:20.000").await;
        world.note(Step::Bundled(FIRST_PART), "11:40:20.000").await;
        world.note(Step::Detected(FIRST_PART), "11:40:20.000").await;
        assert_eq!(world.until().await[1], time("11:00:00.000"));
    }

    #[tokio::test]
    async fn before_the_first_log_is_detected_nothing_is_complete() {
        let world = World::new();
        world.note(Step::Received, "11:00:00.000").await;
        assert_eq!(world.until().await, [the_beginning(), the_beginning()]);
    }

    #[tokio::test]
    async fn it_never_moves_back_and_has_the_first_log_of_a_minute() {
        let world = World::new();
        for received_at in ["11:00:20.000", "10:00:00.000", "11:00:40.000"] {
            world.note(Step::Received, received_at).await;
        }
        let expected = Reached {
            received_at: time("11:00:20.000"),
            at: time(NOW),
        };
        assert_eq!(world.read().await.received, Some(expected));
    }

    #[tokio::test]
    async fn a_process_reads_nothing_twice_in_a_minute() {
        let world = World::new();
        let progress = Progress::new(world.kv.clone(), world.clock.clone());
        let source_id = syslog();
        let note = async |received_at| {
            let received_at = time(received_at);
            progress
                .note(&source_id, Step::Received, &received_at)
                .await
        };
        note("11:00:20.000").await.unwrap();
        world.kv.faults.fail_next(
            "kv.get",
            crate::ErrorKind::Retryable,
            crate::testing::FaultTiming::Before,
        );
        note("11:00:40.000").await.unwrap();
        note("11:01:40.000").await.unwrap_err();
        note("11:01:40.000").await.unwrap();
    }

    #[tokio::test]
    async fn a_log_that_never_arrives_does_not_hold_up_its_source_for_ever() {
        let world = World::new();
        world.note(Step::Bundled(FIRST_PART), "11:00:00.000").await;
        world.clock.advance_ms(KEEP_FOR_MS - 1);
        assert_eq!(world.until().await[1], the_beginning());
        world.clock.advance_ms(1);
        assert_eq!(world.until().await[1], world.clock.now());
    }
}
