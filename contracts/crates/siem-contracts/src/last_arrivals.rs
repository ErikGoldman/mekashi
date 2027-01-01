//! When each sender was heard last. Whoever handles new logs notes it, so nobody has to look for it in the stored events.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use crate::interfaces::{Kv, KvKey};
use crate::settings::{improve_record, read_record};
use crate::{
    Entity, ErrorKind, ExpectedSender, InterfaceError, Result, SourceId, Timestamp, kv_keys,
};

const MINUTE_MS: i64 = 60 * 1000;

/// Knows the end of the minute in which something arrived last. So a sender costs one write a minute, however much it
/// sends, and nobody looks silent too early.
pub struct LastArrivals {
    kv: Arc<dyn Kv>,
    /// What this process knows to be noted. There is one for each sender.
    noted: Mutex<HashMap<KvKey, Timestamp>>,
}

impl LastArrivals {
    pub fn new(kv: Arc<dyn Kv>) -> Self {
        Self {
            kv,
            noted: Mutex::default(),
        }
    }

    /// Without an entity, it is about the whole source. An earlier arrival than the one that is known changes nothing.
    pub async fn note(
        &self,
        source_id: &SourceId,
        entity: Option<&Entity>,
        arrival: &Timestamp,
    ) -> Result<()> {
        let key = kv_keys::last_arrival(source_id, entity);
        let arrival = end_of_minute(arrival)?;
        let is_noted = |noted: &HashMap<_, _>| noted.get(&key).is_some_and(|it| *it >= arrival);
        if is_noted(&self.noted.lock().expect("nobody panics with it")) {
            return Ok(());
        }
        let later = |known: Option<&Timestamp>| {
            let is_later = known.is_none_or(|known| *known < arrival);
            is_later.then(|| (arrival.clone(), None))
        };
        improve_record(&*self.kv, &key, later).await?;
        let mut noted = self.noted.lock().expect("nobody panics with it");
        noted.insert(key, arrival);
        Ok(())
    }
}

/// In the order of the senders. None for one that was never heard.
pub async fn last_arrivals(
    kv: &dyn Kv,
    senders: &[ExpectedSender],
) -> Result<Vec<Option<Timestamp>>> {
    let keys = senders
        .iter()
        .map(|sender| kv_keys::last_arrival(&sender.source_id, sender.entity.as_ref()));
    let keys: Vec<KvKey> = keys.collect();
    let notes = kv.batch_get(&keys).await?.into_iter();
    notes
        .map(|note| note.as_ref().map(read_record).transpose())
        .collect()
}

fn end_of_minute(time: &Timestamp) -> Result<Timestamp> {
    let invalid = |error| InterfaceError::new(ErrorKind::Permanent, format!("{time:?}: {error}"));
    let unix_ms = time.unix_ms().map_err(invalid)?;
    let to_the_end = (-unix_ms).rem_euclid(MINUTE_MS);
    Timestamp::from_unix_ms(unix_ms + to_the_end).map_err(invalid)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::interfaces::KvRecord;
    use crate::testing::MemoryKv;
    use crate::time::SystemClock;

    fn kv() -> Arc<dyn Kv> {
        Arc::new(MemoryKv::new(Arc::new(SystemClock)))
    }

    async fn note(arrivals: &LastArrivals, time: &str) {
        let arrival = format!("2026-01-15T{time}Z").parse().unwrap();
        let source_id = "syslog".parse().unwrap();
        arrivals.note(&source_id, None, &arrival).await.unwrap();
    }

    async fn noted(kv: &dyn Kv) -> KvRecord {
        let source_id = "syslog".parse().unwrap();
        let key = kv_keys::last_arrival(&source_id, None);
        kv.get(&key).await.unwrap()
    }

    #[tokio::test]
    async fn the_last_arrival_never_moves_back() {
        let kv = kv();
        for (time, expected) in [
            ("10:05:00.001", "10:06"),
            ("10:04:00.000", "10:06"),
            ("10:07:00.000", "10:07"),
        ] {
            // One that starts again knows nothing of what it noted.
            note(&LastArrivals::new(kv.clone()), time).await;
            let expected = format!("\"2026-01-15T{expected}:00.000Z\"");
            assert_eq!(noted(&*kv).await.value, expected);
        }
    }

    #[tokio::test]
    async fn a_sender_costs_one_write_a_minute() {
        let kv = kv();
        let workers = [(); 2].map(|()| LastArrivals::new(kv.clone()));
        note(&workers[0], "10:05:01.000").await;
        let first = noted(&*kv).await.version;
        for worker in &workers {
            note(worker, "10:05:59.999").await;
        }
        assert_eq!(noted(&*kv).await.version, first);
        note(&workers[1], "10:06:00.001").await;
        assert_ne!(noted(&*kv).await.version, first);
    }
}
