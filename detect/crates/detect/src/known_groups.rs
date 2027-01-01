use std::collections::HashSet;
use std::sync::Mutex;

use siem_contracts::interfaces::KvKey;

/// They take about 20 MB.
const REMEMBERED: usize = 100_000;

/// The groups of which this detector knows that everybody has heard of their match. No event can change anything about
/// them, so they need no notes and no counts. An attack that goes on would otherwise write to one place of the database
/// with each batch of each detector, and such a place takes only about 1,000 changes a second.
///
/// It can forget a group. Then the counts say it again.
#[derive(Default)]
pub struct KnownGroups(Mutex<HashSet<KvKey>>);

impl KnownGroups {
    pub(crate) fn has(&self, counts: &KvKey) -> bool {
        self.0.lock().unwrap().contains(counts)
    }

    pub(crate) fn add(&self, counts: &KvKey) {
        let mut known = self.0.lock().unwrap();
        if known.len() >= REMEMBERED {
            known.clear();
        }
        known.insert(counts.clone());
    }
}
