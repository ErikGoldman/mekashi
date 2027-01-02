use std::collections::HashMap;
use std::sync::Mutex;

use crate::interfaces::KvKey;
use crate::{ErrorKind, InterfaceError, Result, Timestamp};

pub(crate) const MINUTE_MS: i64 = 60 * 1000;

/// What this process knows to be noted, and for which minute. So each record costs one write a minute, however much happens.
#[derive(Default)]
pub(crate) struct NotedMinutes(Mutex<HashMap<KvKey, Timestamp>>);

impl NotedMinutes {
    /// Also if a later one is.
    pub fn have(&self, key: &KvKey, end_of_minute: &Timestamp) -> bool {
        let noted = self.0.lock().expect("nobody panics with it");
        noted.get(key).is_some_and(|it| it >= end_of_minute)
    }

    pub fn add(&self, key: KvKey, end_of_minute: Timestamp) {
        let mut noted = self.0.lock().expect("nobody panics with it");
        noted.insert(key, end_of_minute);
    }
}

pub(crate) fn end_of_minute(time: &Timestamp) -> Result<Timestamp> {
    let to_the_end = (-in_ms(time)?).rem_euclid(MINUTE_MS);
    later(time, to_the_end)
}

pub(crate) fn later(time: &Timestamp, ms: i64) -> Result<Timestamp> {
    Timestamp::from_unix_ms(in_ms(time)? + ms).map_err(|error| invalid(time, error))
}

pub(crate) fn in_ms(time: &Timestamp) -> Result<i64> {
    time.unix_ms().map_err(|error| invalid(time, error))
}

fn invalid(time: &Timestamp, error: impl std::fmt::Display) -> InterfaceError {
    InterfaceError::new(ErrorKind::Permanent, format!("{time:?}: {error}"))
}
