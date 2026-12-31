use siem_contracts::Timestamp;

pub(crate) const MINUTE_MS: i64 = 60 * 1000;
pub(crate) const HOUR_MS: i64 = 60 * MINUTE_MS;
pub(crate) const DAY_MS: i64 = 24 * HOUR_MS;

pub(crate) fn unix_ms(time: &Timestamp) -> u64 {
    let unix_ms = time.unix_ms().expect("a timestamp is a valid time");
    u64::try_from(unix_ms).expect("no clock is before 1970")
}

pub(crate) fn after(time: &Timestamp, milliseconds: i64) -> Timestamp {
    let unix_ms = time.unix_ms().expect("a timestamp is a valid time");
    Timestamp::from_unix_ms(unix_ms + milliseconds).expect("it is a few days later")
}
