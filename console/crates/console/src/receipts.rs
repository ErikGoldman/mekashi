//! Notes which channel accepted which alert, so that one that fails does not make the others repeat it.

use siem_contracts::interfaces::{Clock, Kv, KvKey};
use siem_contracts::{AlertChannel, ErrorKind, Id, InterfaceError, Result, Timestamp};

/// Longer than any queue keeps a message, so an alert that is delivered again finds its receipts.
const KEEP_DAYS: i64 = 30;
const DAY_MS: i64 = 24 * 60 * 60 * 1000;

/// For each channel, whether it is noted that it accepted the alert.
pub async fn who_has(kv: &dyn Kv, alert_id: &Id, channels: &[AlertChannel]) -> Result<Vec<bool>> {
    let keys: Vec<_> = channels.iter().map(|it| receipt(alert_id, it)).collect();
    let found = kv.batch_get(&keys).await?;
    Ok(found.iter().map(Option::is_some).collect())
}

/// Call it only after the channel accepted the alert.
pub(crate) async fn note(
    kv: &dyn Kv,
    clock: &dyn Clock,
    alert_id: &Id,
    channel: &AlertChannel,
) -> Result<()> {
    let now = clock.now();
    let expires_at = in_days(&now, KEEP_DAYS)?;
    let key = receipt(alert_id, channel);
    match kv.put_if_absent(&key, &now, Some(&expires_at)).await {
        Err(error) if error.kind == ErrorKind::Conflict => Ok(()),
        noted => noted.map(|_| ()),
    }
}

fn receipt(alert_id: &Id, channel: &AlertChannel) -> KvKey {
    KvKey {
        partition: format!("alert_receipt/{}", alert_id.as_str()),
        sort: channel.channel_id.to_string(),
    }
}

fn in_days(now: &Timestamp, days: i64) -> Result<Timestamp> {
    let later = now.unix_ms().map(|it| it + days * DAY_MS);
    later
        .and_then(Timestamp::from_unix_ms)
        .map_err(|error| InterfaceError::new(ErrorKind::Permanent, error.to_string()))
}
