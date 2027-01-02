use std::collections::{BTreeMap, BTreeSet};

use siem_contracts::interfaces::Kv;
use siem_contracts::progress::{SourceProgress, progress_of};
use siem_contracts::test_log::{Entrance, TestState};
use siem_contracts::{InterfaceError, SourceId, Timestamp};

/// Up to which time the logs of some sources are known. Those that arrived later can still be on their way, and while nobody can
/// reach the system there are none. So nobody is silent only because of what goes wrong here.
pub struct KnownLogs {
    now: Timestamp,
    progress: BTreeMap<SourceId, SourceProgress>,
    /// None if nobody tests it.
    entrance: Option<Entrance>,
}

impl KnownLogs {
    /// Whoever also reads the last arrivals has to do that afterwards.
    pub async fn read(
        kv: &dyn Kv,
        sources: BTreeSet<SourceId>,
        now: Timestamp,
    ) -> Result<Self, InterfaceError> {
        let sources: Vec<SourceId> = sources.into_iter().collect();
        let progress = progress_of(kv, &sources).await?;
        Ok(Self {
            now,
            progress: sources.into_iter().zip(progress).collect(),
            entrance: TestState::read(kv).await?.entrance,
        })
    }

    /// For any log of the source. Panics for a source that was not asked for.
    pub fn of_source_until(&self, source_id: &SourceId) -> Result<Timestamp, InterfaceError> {
        self.at_most_until_closed(self.progress[source_id].bundled_until(&self.now))
    }

    /// For what is in the logs, such as the name of a machine.
    pub fn of_machines_until(&self, source_id: &SourceId) -> Result<Timestamp, InterfaceError> {
        self.at_most_until_closed(self.progress[source_id].detected_until(&self.now))
    }

    fn at_most_until_closed(&self, known_until: Timestamp) -> Result<Timestamp, InterfaceError> {
        match &self.entrance {
            Some(entrance) => Ok(known_until.min(entrance.open_until(&self.now)?)),
            None => Ok(known_until),
        }
    }

    /// Before that, nobody could send for a while.
    pub fn open_again_since(&self) -> Option<&Timestamp> {
        self.entrance.as_ref()?.open_again_since.as_ref()
    }
}
