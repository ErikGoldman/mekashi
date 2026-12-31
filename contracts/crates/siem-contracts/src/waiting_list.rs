//! Things that wait for a worker, each with a note in the KV store.
//!
//! `core/waiting_list` proves what follows: no change is missed, and no thing is handled twice within the interval
//! that a worker claims. That needs each write here to fail if the note has changed.

use std::sync::Arc;

use async_trait::async_trait;
use serde::de::{DeserializeOwned, IgnoredAny};
use serde::{Deserialize, Serialize};

use crate::interfaces::{AmountOfWork, Clock, Kv, KvKey, Work};
use crate::settings::{find_with_version, read_record};
use crate::{ErrorKind, Result, Timestamp};

const PAGE: usize = 100;
/// Several stages can ask for the same thing at once.
const MAX_TRIES: usize = 10;

/// `partition` holds one note for each thing.
pub struct WaitingList<'a> {
    pub kv: &'a dyn Kv,
    pub partition: &'a str,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct Note<T> {
    /// What a worker must know about the thing.
    about: T,
    is_waiting: bool,
    not_before_unix_ms: i64,
}

/// Something that waits, as it was when it was read.
#[derive(Clone, Debug)]
pub struct Waiting<T> {
    pub key: KvKey,
    pub about: T,
    /// When the interval after the last claim is over.
    pub not_before_unix_ms: i64,
    version: String,
}

pub struct WaitingPage<T> {
    pub waiting: Vec<Waiting<T>>,
    pub next_page: Option<String>,
}

/// How much waits in one of the lists.
pub struct WorkInList {
    pub kv: Arc<dyn Kv>,
    pub clock: Arc<dyn Clock>,
    pub partition: &'static str,
}

#[async_trait]
impl Work for WorkInList {
    async fn amount(&self) -> Result<AmountOfWork> {
        let list = WaitingList {
            kv: &*self.kv,
            partition: self.partition,
        };
        let now = self.clock.now().unix_ms().unwrap_or(0);
        let mut amount = AmountOfWork::default();
        let mut page = None;
        loop {
            let found = list.waiting::<IgnoredAny>(page.as_deref()).await?;
            for thing in found.waiting {
                match thing.not_before_unix_ms <= now {
                    true => amount.waiting += 1,
                    false => amount.in_work += 1,
                }
            }
            page = found.next_page;
            if page.is_none() {
                return Ok(amount);
            }
        }
    }
}

impl WaitingList<'_> {
    /// Call it after the thing has changed. It writes even if the thing waits already, because a worker may be
    /// busy with it and may not have seen the change.
    ///
    /// `merge` gets what is written about the thing if it waits already. Otherwise the thing waits at least until
    /// `earliest_unix_ms`.
    pub async fn ask<T: Serialize + DeserializeOwned>(
        &self,
        sort: &str,
        earliest_unix_ms: i64,
        merge: impl Fn(Option<T>) -> T,
    ) -> Result<()> {
        let mut tries = 0;
        loop {
            tries += 1;
            match self.try_to_ask(sort, earliest_unix_ms, &merge).await {
                Err(error) if error.kind == ErrorKind::Conflict && tries < MAX_TRIES => {}
                done => return done,
            }
        }
    }

    async fn try_to_ask<T: Serialize + DeserializeOwned>(
        &self,
        sort: &str,
        earliest_unix_ms: i64,
        merge: impl Fn(Option<T>) -> T,
    ) -> Result<()> {
        let key = self.key(sort);
        let Some((before, version)) = find_with_version::<Note<T>>(self.kv, &key).await? else {
            let note = waiting_note(merge(None), earliest_unix_ms);
            return self.kv.put_if_absent(&key, &note, None).await.map(|_| ());
        };
        let note = match before.is_waiting {
            true => waiting_note(merge(Some(before.about)), before.not_before_unix_ms),
            false => waiting_note(merge(None), before.not_before_unix_ms.max(earliest_unix_ms)),
        };
        let written = self.kv.compare_and_set(&key, &version, &note, None);
        written.await.map(|_| ())
    }

    /// None if the thing does not wait.
    pub async fn find<T: DeserializeOwned>(&self, sort: &str) -> Result<Option<Waiting<T>>> {
        let key = self.key(sort);
        let found = find_with_version::<Note<T>>(self.kv, &key).await?;
        let waiting = found.filter(|(note, _)| note.is_waiting);
        Ok(waiting.map(|(note, version)| Waiting {
            key,
            about: note.about,
            not_before_unix_ms: note.not_before_unix_ms,
            version,
        }))
    }

    /// Notes what is left to do for a thing that was claimed. `rest` gets the newest note, also if it changed since the
    /// claim. If it returns None, the thing no longer waits.
    pub async fn settle<T: Clone + Serialize + DeserializeOwned>(
        &self,
        sort: &str,
        rest: impl Fn(T) -> Option<T>,
    ) -> Result<()> {
        let mut tries = 0;
        loop {
            tries += 1;
            let Some(newest) = self.find::<T>(sort).await? else {
                return Ok(());
            };
            let settled = match rest(newest.about.clone()) {
                Some(about) => {
                    let note = waiting_note(about, newest.not_before_unix_ms);
                    let version = &newest.version;
                    let written = self.kv.compare_and_set(&newest.key, version, &note, None);
                    written.await.map(|_| ())
                }
                None => self.finish(&newest).await,
            };
            match settled {
                Err(error) if error.kind == ErrorKind::Conflict && tries < MAX_TRIES => {}
                settled => return settled,
            }
        }
    }

    fn key(&self, sort: &str) -> KvKey {
        KvKey {
            partition: self.partition.into(),
            sort: sort.into(),
        }
    }

    /// A page can be empty and still have a next one.
    pub async fn waiting<T: DeserializeOwned>(&self, page: Option<&str>) -> Result<WaitingPage<T>> {
        let found = self.kv.query(self.partition, "", page, PAGE).await?;
        let mut waiting = Vec::new();
        for record in found.records {
            let note: Note<T> = read_record(&record)?;
            if note.is_waiting {
                waiting.push(Waiting {
                    key: record.key,
                    about: note.about,
                    not_before_unix_ms: note.not_before_unix_ms,
                    version: record.version,
                });
            }
        }
        Ok(WaitingPage {
            waiting,
            next_page: found.next_page,
        })
    }

    /// Fails with a conflict if somebody has changed the note since it was read.
    pub async fn claim<T: Clone + Serialize>(
        &self,
        seen: &Waiting<T>,
        not_before_unix_ms: i64,
    ) -> Result<Waiting<T>> {
        let note = waiting_note(&seen.about, not_before_unix_ms);
        let written = self
            .kv
            .compare_and_set(&seen.key, &seen.version, &note, None);
        Ok(Waiting {
            version: written.await?,
            not_before_unix_ms,
            ..seen.clone()
        })
    }

    /// The thing still waits if it has changed since the claim. The note stays until the interval is over, so that
    /// the next one who asks knows about it.
    pub async fn close<T: Serialize>(&self, claimed: &Waiting<T>) -> Result<()> {
        match self.finish(claimed).await {
            Err(error) if error.kind == ErrorKind::Conflict => Ok(()),
            closed => closed,
        }
    }

    async fn finish<T: Serialize>(&self, claimed: &Waiting<T>) -> Result<()> {
        let note = to_json(&Note {
            about: &claimed.about,
            is_waiting: false,
            not_before_unix_ms: claimed.not_before_unix_ms,
        });
        let expires_at = Timestamp::from_unix_ms(claimed.not_before_unix_ms)
            .expect("the time of the claim was one");
        let (key, version) = (&claimed.key, &claimed.version);
        let closed = self
            .kv
            .compare_and_set(key, version, &note, Some(&expires_at));
        closed.await.map(|_| ())
    }
}

fn waiting_note(about: impl Serialize, not_before_unix_ms: i64) -> String {
    to_json(&Note {
        about,
        is_waiting: true,
        not_before_unix_ms,
    })
}

fn to_json(note: &impl Serialize) -> String {
    serde_json::to_string(note).expect("notes are valid JSON")
}
