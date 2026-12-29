use std::ops::Range;

use siem_contracts::decisions::RecordState;
use siem_contracts::interfaces::Kv;
use siem_contracts::settings::records_with_prefix;
use siem_contracts::{
    ErrorKind, InterfaceError, RawObjectRef, RawObjectStatus, Result, SourceId, Timestamp, kv_keys,
};

const DAY_MS: i64 = 24 * 60 * 60 * 1000;
/// A source that sent nothing for longer is checked with its tests only.
const RECENT_DAYS: u32 = 7;

/// At most `count` of them, from the last days.
pub(super) async fn newest_raw_files(
    kv: &dyn Kv,
    source_id: &SourceId,
    now: &Timestamp,
    count: usize,
) -> Result<Vec<RawObjectRef>> {
    let mut newest = Vec::new();
    for days_ago in 0..=RECENT_DAYS {
        let mut of_day = raw_files_of_day(kv, source_id, now, days_ago).await?;
        // They are not in order within a day. Any of them will do.
        of_day.truncate(count - newest.len());
        newest.extend(of_day);
        if newest.len() == count {
            break;
        }
    }
    Ok(newest)
}

/// Those of today and of so many days before.
pub(super) async fn raw_files_since(
    kv: &dyn Kv,
    source_id: &SourceId,
    now: &Timestamp,
    days: u32,
) -> Result<Vec<RawObjectRef>> {
    let mut found = Vec::new();
    for days_ago in (0..=days).rev() {
        found.extend(raw_files_of_day(kv, source_id, now, days_ago).await?);
    }
    Ok(found)
}

/// Those with a record that is still waiting after a parser of these versions has read it. The sweeper keeps them, so
/// they can be old.
pub(super) async fn unread_raw_files(
    kv: &dyn Kv,
    source_id: &SourceId,
    versions: Range<u64>,
) -> Result<Vec<RawObjectRef>> {
    let partition = kv_keys::raw_object_statuses(source_id);
    let all: Vec<RawObjectStatus> = records_with_prefix(kv, &partition, "raw/").await?;
    let unread = all.into_iter().filter(|status| {
        let is_waiting = status
            .record_states
            .states()
            .contains(&RecordState::Pending);
        is_waiting && versions.contains(&status.promotion_seq) && !status.deletion_started
    });
    Ok(unread.map(|status| status.raw_object).collect())
}

async fn raw_files_of_day(
    kv: &dyn Kv,
    source_id: &SourceId,
    now: &Timestamp,
    days_ago: u32,
) -> Result<Vec<RawObjectRef>> {
    let day = now.unix_ms().map(|it| it - i64::from(days_ago) * DAY_MS);
    let day = day
        .and_then(Timestamp::from_unix_ms)
        .map_err(|error| InterfaceError::new(ErrorKind::Permanent, error.to_string()))?;
    let prefix = format!("raw/{}/{}/", source_id.as_str(), &day[..10]);
    let partition = kv_keys::raw_object_statuses(source_id);
    let found: Vec<RawObjectStatus> = records_with_prefix(kv, &partition, &prefix).await?;
    let there = found.into_iter().filter(|it| !it.deletion_started);
    Ok(there.map(|status| status.raw_object).collect())
}
