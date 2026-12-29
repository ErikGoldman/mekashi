use std::collections::BTreeSet;

use serde::Serialize;
use serde::de::DeserializeOwned;
use siem_contracts::interfaces::{Kv, KvKey, KvRecord};
use siem_contracts::settings::find_record;
use siem_contracts::{
    EntityType, EntityTypeScope, ErrorKind, GroupingSetting, InterfaceError, Result, Sha256,
    Signal, Timestamp, kv_keys,
};

use crate::case::CaseNumber;
use crate::group::{GroupId, KnownSignal, Limits, LiveGroup};

const DEFAULT_WINDOW_HOURS: u64 = 24;
pub(crate) const DEFAULT_LIMITS: Limits = Limits {
    severe: 250,
    recent: 250,
};
const HOUR_MS: i64 = 60 * 60 * 1000;
const PAGE: usize = 1_000;

/// The records of Scoring in the KV store, apart from the groups that wait for a review. Each is changed on its own.
///
/// | Partition | Record |
/// | --- | --- |
/// | `live_group/DIGEST` | The [`LiveGroup`] |
/// | `group_members/DIGEST` | One for each signal that was counted in the group. It is empty |
/// | `known_signal/SIGNAL` | The [`KnownSignal`] |
/// | `case_parent/CASE` | The older case that this one was merged into. It is written once |
pub(crate) struct GroupStore<'a>(pub &'a dyn Kv);

/// A group with the version that it had when it was read.
pub(crate) struct Seen {
    pub live: LiveGroup,
    /// None if the group does not exist yet.
    version: Option<String>,
}

impl GroupStore<'_> {
    /// The groups of a signal, which the first try writes down.
    pub async fn groups_of_new(&self, signal: &Signal) -> Result<Vec<GroupId>> {
        let mut groups = Vec::new();
        let entities: BTreeSet<_> = signal
            .entities
            .iter()
            .map(|entity| (entity.type_.clone(), entity.value.clone()))
            .collect();
        for (entity_type, entity_value) in entities {
            let hours = match self.setting(&entity_type).await? {
                Some(setting) => setting.window_hours.get(),
                None => DEFAULT_WINDOW_HOURS,
            };
            groups.push(GroupId {
                entity_type,
                entity_value,
                window_start: window_start(&signal.event_time, hours)?,
            });
        }
        let known = KnownSignal {
            groups,
            rule_id: signal.rule_id.clone(),
            source_id: signal.source_id.clone(),
            severity: signal.severity,
            event_time: signal.event_time.clone(),
            event_count: signal.event_ids.len(),
        };
        let key = known_signal_key(&signal.signal_id);
        match self.create(&key, &known).await? {
            Created::New => Ok(known.groups),
            Created::WasThere => self.groups_of(&signal.signal_id).await,
        }
    }

    pub async fn groups_of(&self, signal_id: &Sha256) -> Result<Vec<GroupId>> {
        let known: KnownSignal = read(&self.0.get(&known_signal_key(signal_id)).await?)?;
        Ok(known.groups)
    }

    /// In the same order.
    pub async fn known_signals(&self, signal_ids: &[Sha256]) -> Result<Vec<KnownSignal>> {
        let keys: Vec<KvKey> = signal_ids.iter().map(known_signal_key).collect();
        let records = self.0.batch_get(&keys).await?.into_iter().flatten();
        records.map(|record| read(&record)).collect()
    }

    pub async fn look(&self, group: &GroupId) -> Result<Seen> {
        match self.0.get(&live_group_key(group)).await {
            Ok(record) => Ok(Seen {
                live: read(&record)?,
                version: Some(record.version),
            }),
            Err(error) if error.kind == ErrorKind::NotFound => Ok(Seen {
                live: LiveGroup::default(),
                version: None,
            }),
            Err(error) => Err(error),
        }
    }

    /// Fails with a conflict if the group is not the one that was seen any more.
    pub async fn replace(&self, group: &GroupId, seen: &Seen, live: &LiveGroup) -> Result<()> {
        let (key, value) = (live_group_key(group), json(live));
        match &seen.version {
            Some(version) => self.0.compare_and_set(&key, version, &value, None).await?,
            None => self.0.put_if_absent(&key, &value, None).await?,
        };
        Ok(())
    }

    pub async fn is_member(&self, group: &GroupId, signal_id: &Sha256) -> Result<bool> {
        match self.0.get(&member_key(group, signal_id)).await {
            Ok(_) => Ok(true),
            Err(error) if error.kind == ErrorKind::NotFound => Ok(false),
            Err(error) => Err(error),
        }
    }

    pub async fn add_member(&self, group: &GroupId, signal_id: &Sha256) -> Result<()> {
        self.create(&member_key(group, signal_id), &())
            .await
            .map(|_| ())
    }

    pub async fn members(&self, group: &GroupId) -> Result<Vec<Sha256>> {
        let mut members = Vec::new();
        let mut page = None;
        loop {
            let found = self
                .0
                .query(&members_partition(group), "", page.as_deref(), PAGE)
                .await?;
            for record in found.records {
                let signal_id = Sha256::try_from(record.key.sort.as_str());
                members.push(signal_id.map_err(|error| damaged(&record.key, &error))?);
            }
            page = found.next_page;
            if page.is_none() {
                return Ok(members);
            }
        }
    }

    pub async fn cases_of(&self, groups: &[GroupId]) -> Result<Vec<CaseNumber>> {
        let keys: Vec<KvKey> = groups.iter().map(live_group_key).collect();
        let mut cases = Vec::new();
        for record in self.0.batch_get(&keys).await?.into_iter().flatten() {
            let live: LiveGroup = read(&record)?;
            cases.extend(live.case.map(|case| case.number));
        }
        Ok(cases)
    }

    pub async fn parent(&self, case: CaseNumber) -> Result<Option<CaseNumber>> {
        find_record(self.0, &parent_key(case)).await
    }

    /// Returns the case that it was merged into, now or before.
    pub async fn merge(&self, case: CaseNumber, parent: CaseNumber) -> Result<CaseNumber> {
        match self.create(&parent_key(case), &parent).await? {
            Created::New => Ok(parent),
            Created::WasThere => read(&self.0.get(&parent_key(case)).await?),
        }
    }

    pub async fn limits(&self, group: &GroupId) -> Result<Limits> {
        let setting = self.setting(&group.entity_type).await?;
        Ok(setting.map_or(DEFAULT_LIMITS, |setting| Limits {
            severe: u64::from(setting.keep_severe) as usize,
            recent: (u64::from(setting.keep_newest) as usize).max(1),
        }))
    }

    async fn setting(&self, entity_type: &EntityType) -> Result<Option<GroupingSetting>> {
        let own = kv_keys::grouping(&EntityTypeScope::EntityType(entity_type.clone()));
        match find_record(self.0, &own).await? {
            Some(setting) => Ok(Some(setting)),
            None => find_record(self.0, &kv_keys::grouping(&EntityTypeScope::Global)).await,
        }
    }

    async fn create(&self, key: &KvKey, value: &impl Serialize) -> Result<Created> {
        match self.0.put_if_absent(key, &json(value), None).await {
            Ok(_) => Ok(Created::New),
            Err(error) if error.kind == ErrorKind::Conflict => Ok(Created::WasThere),
            Err(error) => Err(error),
        }
    }
}

enum Created {
    New,
    WasThere,
}

fn window_start(event_time: &Timestamp, hours: u64) -> Result<Timestamp> {
    let invalid = |error: &dyn std::fmt::Display| {
        InterfaceError::new(ErrorKind::Permanent, format!("no window: {error}"))
    };
    let hours = i64::try_from(hours).map_err(|error| invalid(&error))?;
    let time = event_time.unix_ms().map_err(|error| invalid(&error))?;
    let length = hours.saturating_mul(HOUR_MS);
    Timestamp::from_unix_ms(time.div_euclid(length) * length).map_err(|error| invalid(&error))
}

pub(crate) fn json(value: &impl Serialize) -> String {
    serde_json::to_string(value).expect("records of Scoring are valid JSON")
}

pub(crate) fn read<T: DeserializeOwned>(record: &KvRecord) -> Result<T> {
    serde_json::from_str(&record.value).map_err(|error| damaged(&record.key, &error))
}

fn damaged(key: &KvKey, error: &dyn std::fmt::Display) -> InterfaceError {
    let message = format!("{}/{} is damaged: {error}", key.partition, key.sort);
    InterfaceError::new(ErrorKind::Permanent, message)
}

fn live_group_key(group: &GroupId) -> KvKey {
    alone(format!("live_group/{}", group.digest().as_str()))
}

fn members_partition(group: &GroupId) -> String {
    format!("group_members/{}", group.digest().as_str())
}

fn member_key(group: &GroupId, signal_id: &Sha256) -> KvKey {
    KvKey {
        partition: members_partition(group),
        sort: signal_id.to_string(),
    }
}

fn known_signal_key(signal_id: &Sha256) -> KvKey {
    alone(format!("known_signal/{}", signal_id.as_str()))
}

fn parent_key(case: CaseNumber) -> KvKey {
    alone(format!("case_parent/{}", case.id().as_str()))
}

/// For a record that nobody lists together with others.
fn alone(partition: String) -> KvKey {
    KvKey {
        partition,
        sort: "it".into(),
    }
}
