use std::sync::Arc;
use std::time::Duration;

use siem_contracts::interfaces::{Kv, Work};
use siem_contracts::settings::save_record;
use siem_contracts::table_parts::{FIRST_PART, PartNumber, PerPart, TELL_BEFORE_MS, open_parts};
use siem_contracts::{OpenParts, PartsChange, Result, Timestamp, kv_keys};

/// Of raw objects for each open part. Whoever commits them takes 10,000 at once.
const MANY_WAIT: u64 = 30_000;
const FEW_WAIT: u64 = 1_000;
/// It takes about this long until a new part counts and somebody commits what goes there.
const OPEN_MORE_AFTER: Duration = Duration::from_secs(5 * 60);
/// Too many parts cost little, and one that is closed too early is opened again.
const CLOSE_SOME_AFTER: Duration = Duration::from_secs(60 * 60);

/// No queue keeps a message for longer, even if a person sends it again after it failed.
const REMEMBER_MS: i64 = 60 * 24 * 60 * 60 * 1000;

/// Opens more parts of the tables while the commits to the open ones cannot keep up, and closes some of them when there is
/// little to do. What is in a closed part stays there, and everybody still reads it.
pub(crate) struct PartOpener {
    kv: Arc<dyn Kv>,
    to_commit: PerPart<Arc<dyn Work>>,
    /// When it changed the number, or started.
    changed_at_ms: Option<i64>,
    /// When there was last more than a little to do.
    busy_at_ms: i64,
}

impl PartOpener {
    pub fn new(kv: Arc<dyn Kv>, to_commit: PerPart<Arc<dyn Work>>) -> Self {
        Self {
            kv,
            to_commit,
            changed_at_ms: None,
            busy_at_ms: 0,
        }
    }

    pub async fn look(&mut self, now_ms: i64) -> Result<()> {
        let known = open_parts(&*self.kv).await?;
        let last = known.newest_last();
        let waiting = self.waiting_for_each(last).await?;
        let changed_at_ms = *self.changed_at_ms.get_or_insert(now_ms);
        if waiting > FEW_WAIT {
            self.busy_at_ms = now_ms;
        }
        let calm_since_ms = self.busy_at_ms.max(changed_at_ms);
        let right = if waiting > MANY_WAIT && has_passed(OPEN_MORE_AFTER, changed_at_ms, now_ms) {
            twice_as_many(last)
        } else if has_passed(CLOSE_SOME_AFTER, calm_since_ms, now_ms) {
            half_as_many(last)
        } else {
            last
        };
        if right != last {
            tracing::info!(?last, ?right, waiting, "another last open part");
            self.open_until(right, known, now_ms).await?;
            self.changed_at_ms = Some(now_ms);
        }
        Ok(())
    }

    async fn waiting_for_each(&self, last: PartNumber) -> Result<u64> {
        let mut waiting = 0;
        for (_, work) in self.to_commit.iter().filter(|(part, _)| *part <= last) {
            waiting += work.amount().await?.waiting;
        }
        Ok(waiting / count_until(last))
    }

    async fn open_until(&self, last: PartNumber, known: OpenParts, now_ms: i64) -> Result<()> {
        let change = PartsChange {
            since: time(now_ms + TELL_BEFORE_MS),
            last,
        };
        let mut changes = without_forgotten(known.changes, &time(now_ms - REMEMBER_MS));
        changes.push(change);
        let open = OpenParts { changes, ..known };
        save_record(&*self.kv, &kv_keys::open_parts(), &open).await
    }
}

/// The last change before `cutoff` stays, because it still counted then.
fn without_forgotten(mut changes: Vec<PartsChange>, cutoff: &Timestamp) -> Vec<PartsChange> {
    let before = changes.iter().filter(|change| change.since <= *cutoff);
    let forgotten = before.count().saturating_sub(1);
    changes.split_off(forgotten)
}

fn time(unix_ms: i64) -> Timestamp {
    Timestamp::from_unix_ms(unix_ms).expect("close to now")
}

fn has_passed(time: Duration, since_ms: i64, now_ms: i64) -> bool {
    i128::from(now_ms) - i128::from(since_ms) >= i128::try_from(time.as_millis()).expect("short")
}

fn count_until(last: PartNumber) -> u64 {
    u64::from(last) + 1
}

fn twice_as_many(last: PartNumber) -> PartNumber {
    let more = PartNumber::try_from(2 * count_until(last) - 1);
    more.unwrap_or(last)
}

fn half_as_many(last: PartNumber) -> PartNumber {
    let fewer = (count_until(last) / 2).saturating_sub(1);
    PartNumber::try_from(fewer).unwrap_or(FIRST_PART)
}
