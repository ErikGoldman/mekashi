use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex};

use siem_contracts::interfaces::{Clock, Kv};
use siem_contracts::last_arrivals::LastArrivals;
use siem_contracts::{Entity, Event, InterfaceError, SourceId, Timestamp};

use crate::findings::unix_ms;
use crate::silence_checker::expected_senders;

/// Somebody who is new on the list counts as heard from then on, so nothing is lost in the meantime.
const LIST_IS_GOOD_FOR_MS: u64 = 60 * 1000;

type Sender = (SourceId, Entity);

/// Notes when the machines on the list of expected senders were heard last. The list is short and the events name very many
/// machines, so the others are left out.
pub struct WatchedArrivals {
    kv: Arc<dyn Kv>,
    clock: Arc<dyn Clock>,
    arrivals: LastArrivals,
    list: Mutex<Option<WatchList>>,
}

#[derive(Clone)]
struct WatchList {
    senders: Arc<HashSet<Sender>>,
    read_at: u64,
}

impl WatchedArrivals {
    pub fn new(kv: Arc<dyn Kv>, clock: Arc<dyn Clock>) -> Self {
        Self {
            arrivals: LastArrivals::new(kv.clone()),
            kv,
            clock,
            list: Mutex::default(),
        }
    }

    /// Once more changes nothing.
    pub(crate) async fn note(&self, events: &[Event]) -> Result<(), InterfaceError> {
        let watched = self.watched().await?;
        let mut newest: HashMap<&Sender, &Timestamp> = HashMap::new();
        for event in events {
            for entity in &event.entities {
                let sender = (event.source_id.clone(), entity.clone());
                if let Some(sender) = watched.get(&sender) {
                    let known = newest.entry(sender).or_insert(&event.received_at);
                    *known = (*known).max(&event.received_at);
                }
            }
        }
        for ((source_id, entity), arrival) in newest {
            self.arrivals.note(source_id, Some(entity), arrival).await?;
        }
        Ok(())
    }

    async fn watched(&self) -> Result<Arc<HashSet<Sender>>, InterfaceError> {
        let now = unix_ms(&self.clock.now());
        let known = self.list.lock().expect("nobody panics with it").clone();
        if let Some(list) = known.filter(|list| now < list.read_at + LIST_IS_GOOD_FOR_MS) {
            return Ok(list.senders);
        }
        let senders = expected_senders(&*self.kv).await?.into_iter();
        let machines = senders.filter_map(|sender| Some((sender.source_id, sender.entity?)));
        let senders = Arc::new(machines.collect());
        *self.list.lock().expect("nobody panics with it") = Some(WatchList {
            senders: Arc::clone(&senders),
            read_at: now,
        });
        Ok(senders)
    }
}
