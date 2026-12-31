//! What a provider has told us over SCIM about its people and groups.

use std::collections::BTreeSet;
use std::sync::Arc;

use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use siem_contracts::interfaces::{Kv, KvKey};
use siem_contracts::settings::{find_record, find_with_version, records_with_prefix};
use siem_contracts::{ErrorKind, InterfaceError, Result};
use uuid::Uuid;

/// Of one provider. If a person turns SCIM off and on again, a new one begins, because nobody knows what the old one missed.
#[derive(Clone)]
pub(crate) struct Directory {
    pub kv: Arc<dyn Kv>,
    pub id: String,
}

/// A person or a group.
pub(crate) trait Entry: Serialize + DeserializeOwned + Clone + Send + Sync {
    const PARTITION: &'static str;
    fn id(&self) -> &str;
    fn is_deleted(&self) -> bool;
}

/// Only what decides who may come in. A provider can send much more about people, and nothing of that is kept.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub(crate) struct Member {
    pub id: String,
    pub user_name: String,
    pub external_id: Option<String>,
    pub emails: Vec<String>,
    pub is_active: bool,
    /// The record stays, so that the person is known to be gone.
    pub is_deleted: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub(crate) struct Group {
    pub id: String,
    pub name: String,
    pub external_id: Option<String>,
    /// The IDs of people.
    pub members: BTreeSet<String>,
    pub is_deleted: bool,
}

impl Entry for Member {
    const PARTITION: &'static str = "directory_member";
    fn id(&self) -> &str {
        &self.id
    }
    fn is_deleted(&self) -> bool {
        self.is_deleted
    }
}

impl Entry for Group {
    const PARTITION: &'static str = "directory_group";
    fn id(&self) -> &str {
        &self.id
    }
    fn is_deleted(&self) -> bool {
        self.is_deleted
    }
}

pub(crate) fn new_id() -> String {
    Uuid::new_v4().to_string()
}

impl Member {
    fn has_address(&self, address: &str) -> bool {
        let mut own = self.emails.iter().chain([&self.user_name]);
        own.any(|own| own.eq_ignore_ascii_case(address))
    }

    pub fn may_come_in(&self) -> bool {
        self.is_active && !self.is_deleted
    }
}

impl Directory {
    pub async fn add<T: Entry>(&self, entry: &T) -> Result<()> {
        let key = self.key::<T>(entry.id());
        self.kv.put_if_absent(&key, &to_json(entry), None).await?;
        Ok(())
    }

    pub async fn find<T: Entry>(&self, id: &str) -> Result<Option<T>> {
        let entry: Option<T> = find_record(&*self.kv, &self.key::<T>(id)).await?;
        Ok(entry.filter(|entry| !entry.is_deleted()))
    }

    /// Without those that were deleted.
    pub async fn all<T: Entry>(&self) -> Result<Vec<T>> {
        let mut all: Vec<T> = self.with_deleted().await?;
        all.retain(|entry| !entry.is_deleted());
        Ok(all)
    }

    async fn with_deleted<T: Entry>(&self) -> Result<Vec<T>> {
        records_with_prefix(&*self.kv, T::PARTITION, &format!("{}/", self.id)).await
    }

    /// Returns None if there is no such entry. `new` sees exactly what it replaces, so it can run more than once.
    pub async fn try_change<T: Entry, E: From<InterfaceError>>(
        &self,
        id: &str,
        new: impl Fn(&T) -> std::result::Result<T, E>,
    ) -> std::result::Result<Option<T>, E> {
        let key = self.key::<T>(id);
        loop {
            let found: Option<(T, String)> = find_with_version(&*self.kv, &key).await?;
            let Some((old, version)) = found.filter(|(entry, _)| !entry.is_deleted()) else {
                return Ok(None);
            };
            let new = new(&old)?;
            let changed = self
                .kv
                .compare_and_set(&key, &version, &to_json(&new), None)
                .await;
            match changed {
                Err(error) if error.kind == ErrorKind::Conflict => {}
                changed => return Ok(changed.map(|_| Some(new))?),
            }
        }
    }

    /// Of the person with this address. None if the provider never told us about them. If it knows several, one that is out
    /// comes first.
    pub async fn member_with(&self, address: &str) -> Result<Option<String>> {
        let mut own: Vec<Member> = self.with_deleted().await?;
        own.retain(|member| member.has_address(address));
        let first = own
            .into_iter()
            .min_by_key(|member| (member.is_deleted, member.is_active));
        Ok(first.map(|member| member.id))
    }

    /// The groups of a person, by every name that a setting could use. None if the person may not come in.
    pub async fn groups_of(&self, member_id: &str) -> Result<Option<Vec<String>>> {
        let member: Option<Member> = self.find(member_id).await?;
        if !member.is_some_and(|member| member.may_come_in()) {
            return Ok(None);
        }
        let mut groups: Vec<Group> = self.all().await?;
        groups.retain(|group| group.members.contains(member_id));
        let names = groups
            .into_iter()
            .flat_map(|group| [Some(group.name), group.external_id]);
        Ok(Some(names.flatten().collect()))
    }

    fn key<T: Entry>(&self, id: &str) -> KvKey {
        KvKey {
            partition: T::PARTITION.into(),
            sort: format!("{}/{id}", self.id),
        }
    }
}

fn to_json(entry: &impl Entry) -> String {
    serde_json::to_string(entry).expect("an entry is valid JSON")
}
