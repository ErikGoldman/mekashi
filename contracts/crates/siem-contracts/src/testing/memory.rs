use std::collections::{BTreeMap, HashMap};
use std::sync::atomic::{AtomicI64, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use async_trait::async_trait;

use super::Faults;
use crate::interfaces::{
    BlobPage, BlobStore, Clock, GroupCounts, Kv, KvKey, KvPage, KvRecord, RunningCounts, Secrets,
    require_small_value,
};
use crate::{BlobPath, ErrorKind, InterfaceError, Result, Timestamp};

/// Takes up to `limit` items that follow `page`, the name of the last item already returned.
fn next_items<T>(
    ordered: impl Iterator<Item = (String, T)>,
    page: Option<&str>,
    limit: usize,
) -> (Vec<T>, Option<String>) {
    let mut remaining =
        ordered.skip_while(|(name, _)| page.is_some_and(|last| name.as_str() <= last));
    let (names, items): (Vec<String>, Vec<T>) = remaining.by_ref().take(limit).unzip();
    let next_page = remaining.next().and(names.last().cloned());
    (items, next_page)
}

fn require_positive_limit(limit: usize) -> Result<()> {
    if limit == 0 {
        return Err(InterfaceError::new(
            ErrorKind::Permanent,
            "limit must be at least 1",
        ));
    }
    Ok(())
}

#[derive(Default)]
pub struct MemoryBlobStore {
    pub faults: Faults,
    objects: Mutex<BTreeMap<String, Vec<u8>>>,
}

impl MemoryBlobStore {
    fn read(&self, path: &BlobPath) -> Result<Vec<u8>> {
        self.objects
            .lock()
            .unwrap()
            .get(path.as_str())
            .cloned()
            .ok_or_else(|| InterfaceError::new(ErrorKind::NotFound, path.as_str()))
    }
}

#[async_trait]
impl BlobStore for MemoryBlobStore {
    async fn put_new(&self, path: &BlobPath, data: &[u8]) -> Result<()> {
        self.faults
            .around("blob.put_new", async {
                let mut objects = self.objects.lock().unwrap();
                if objects.contains_key(path.as_str()) {
                    return Err(InterfaceError::new(ErrorKind::Conflict, path.as_str()));
                }
                objects.insert(path.to_string(), data.to_vec());
                Ok(())
            })
            .await
    }

    async fn get(&self, path: &BlobPath) -> Result<Vec<u8>> {
        self.faults
            .around("blob.get", async { self.read(path) })
            .await
    }

    async fn get_range(&self, path: &BlobPath, offset: u64, length: u64) -> Result<Vec<u8>> {
        self.faults
            .around("blob.get_range", async {
                let data = self.read(path)?;
                let offset = usize::try_from(offset).unwrap_or(usize::MAX);
                let length = usize::try_from(length).unwrap_or(usize::MAX);
                Ok(data.into_iter().skip(offset).take(length).collect())
            })
            .await
    }

    async fn list(&self, prefix: &str, page: Option<&str>, limit: usize) -> Result<BlobPage> {
        self.faults
            .around("blob.list", async {
                require_positive_limit(limit)?;
                let objects = self.objects.lock().unwrap();
                let matching = objects
                    .keys()
                    .filter(|path| path.starts_with(prefix))
                    .map(|path| (path.clone(), path.clone()));
                let (paths, next_page) = next_items(matching, page, limit);
                let paths = paths
                    .into_iter()
                    .map(|path| BlobPath::try_from(path).expect("stored under a valid path"))
                    .collect();
                Ok(BlobPage { paths, next_page })
            })
            .await
    }

    async fn delete(&self, path: &BlobPath) -> Result<()> {
        self.faults
            .around("blob.delete", async {
                self.objects.lock().unwrap().remove(path.as_str());
                Ok(())
            })
            .await
    }
}

#[derive(Clone)]
struct StoredValue {
    value: String,
    version: String,
    expires_at: Option<Timestamp>,
}

pub struct MemoryKv {
    pub faults: Faults,
    clock: Arc<dyn Clock>,
    records: Mutex<BTreeMap<KvKey, StoredValue>>,
    /// With the time until which they are kept. A real database can keep them longer.
    counts: Mutex<BTreeMap<KvKey, (GroupCounts, Timestamp)>>,
    last_version: AtomicU64,
}

impl MemoryKv {
    pub fn new(clock: Arc<dyn Clock>) -> Self {
        Self {
            faults: Faults::default(),
            clock,
            records: Mutex::default(),
            counts: Mutex::default(),
            last_version: AtomicU64::new(0),
        }
    }

    fn live_records(&self) -> Vec<KvRecord> {
        let now = self.clock.now();
        self.records
            .lock()
            .unwrap()
            .iter()
            .filter(|(_, stored)| stored.is_live(&now))
            .map(|(key, stored)| stored.to_record(key))
            .collect()
    }

    fn find(&self, key: &KvKey) -> Option<KvRecord> {
        let now = self.clock.now();
        self.records
            .lock()
            .unwrap()
            .get(key)
            .filter(|stored| stored.is_live(&now))
            .map(|stored| stored.to_record(key))
    }

    /// Writes only if the live record's version is `expected`, where `None` means no live record.
    fn write_if(
        &self,
        key: &KvKey,
        expected: Option<&str>,
        value: &str,
        expires_at: Option<&Timestamp>,
    ) -> Result<String> {
        key.require_valid()?;
        require_small_value(value)?;
        let now = self.clock.now();
        let mut records = self.records.lock().unwrap();
        let current = records
            .get(key)
            .filter(|stored| stored.is_live(&now))
            .map(|stored| stored.version.as_str());
        if current != expected {
            return Err(InterfaceError::new(
                ErrorKind::Conflict,
                format!("{}/{}", key.partition, key.sort),
            ));
        }
        let version = (self.last_version.fetch_add(1, Ordering::Relaxed) + 1).to_string();
        records.insert(
            key.clone(),
            StoredValue {
                value: value.to_owned(),
                version: version.clone(),
                expires_at: expires_at.cloned(),
            },
        );
        Ok(version)
    }
}

impl StoredValue {
    fn is_live(&self, now: &Timestamp) -> bool {
        self.expires_at.as_ref().is_none_or(|expiry| now < expiry)
    }

    fn to_record(&self, key: &KvKey) -> KvRecord {
        KvRecord {
            key: key.clone(),
            value: self.value.clone(),
            version: self.version.clone(),
        }
    }
}

#[async_trait]
impl Kv for MemoryKv {
    async fn get(&self, key: &KvKey) -> Result<KvRecord> {
        self.faults
            .around("kv.get", async {
                key.require_valid()?;
                self.find(key).ok_or_else(|| {
                    InterfaceError::new(
                        ErrorKind::NotFound,
                        format!("{}/{}", key.partition, key.sort),
                    )
                })
            })
            .await
    }

    async fn put_if_absent(
        &self,
        key: &KvKey,
        value: &str,
        expires_at: Option<&Timestamp>,
    ) -> Result<String> {
        self.faults
            .around("kv.put_if_absent", async {
                self.write_if(key, None, value, expires_at)
            })
            .await
    }

    async fn compare_and_set(
        &self,
        key: &KvKey,
        expected_version: &str,
        value: &str,
        expires_at: Option<&Timestamp>,
    ) -> Result<String> {
        self.faults
            .around("kv.compare_and_set", async {
                self.write_if(key, Some(expected_version), value, expires_at)
            })
            .await
    }

    async fn query(
        &self,
        partition: &str,
        sort_prefix: &str,
        page: Option<&str>,
        limit: usize,
    ) -> Result<KvPage> {
        self.faults
            .around("kv.query", async {
                require_positive_limit(limit)?;
                let matching = self
                    .live_records()
                    .into_iter()
                    .filter(|record| {
                        record.key.partition == partition
                            && record.key.sort.starts_with(sort_prefix)
                    })
                    .map(|record| (record.key.sort.clone(), record));
                let (records, next_page) = next_items(matching, page, limit);
                Ok(KvPage { records, next_page })
            })
            .await
    }

    async fn batch_get(&self, keys: &[KvKey]) -> Result<Vec<Option<KvRecord>>> {
        self.faults
            .around("kv.batch_get", async {
                let find = |key: &KvKey| key.require_valid().map(|()| self.find(key));
                keys.iter().map(find).collect()
            })
            .await
    }
}

#[async_trait]
impl RunningCounts for MemoryKv {
    async fn add(
        &self,
        group: &KvKey,
        more: GroupCounts,
        keep_until: &Timestamp,
    ) -> Result<GroupCounts> {
        self.faults
            .around("counts.add", async {
                group.require_valid()?;
                let mut counts = self.counts.lock().unwrap();
                let now = self.clock.now();
                counts.retain(|_, (_, keep_until)| now < *keep_until);
                let new = (GroupCounts::default(), keep_until.clone());
                let (counts, kept_until) = counts.entry(group.clone()).or_insert(new);
                *kept_until = keep_until.clone();
                counts.counting += more.counting;
                counts.completing += more.completing;
                counts.reports += more.reports;
                Ok(*counts)
            })
            .await
    }
}

#[derive(Default)]
pub struct MemorySecrets {
    pub faults: Faults,
    values: Mutex<HashMap<String, String>>,
}

impl MemorySecrets {
    pub fn insert(&self, name: &str, value: &str) {
        self.values
            .lock()
            .unwrap()
            .insert(name.to_owned(), value.to_owned());
    }
}

#[async_trait]
impl Secrets for MemorySecrets {
    async fn get(&self, name: &str) -> Result<String> {
        self.faults
            .around("secrets.get", async {
                self.values
                    .lock()
                    .unwrap()
                    .get(name)
                    .cloned()
                    .ok_or_else(|| InterfaceError::new(ErrorKind::NotFound, name))
            })
            .await
    }
}

/// A clock that moves only when told to.
pub struct ManualClock {
    unix_ms: AtomicI64,
}

impl ManualClock {
    pub fn starting_at(time: &Timestamp) -> Self {
        Self {
            unix_ms: AtomicI64::new(time.unix_ms().expect("a day that exists")),
        }
    }

    pub fn advance_ms(&self, milliseconds: i64) {
        self.unix_ms.fetch_add(milliseconds, Ordering::Relaxed);
    }
}

impl Clock for ManualClock {
    fn now(&self) -> Timestamp {
        Timestamp::from_unix_ms(self.unix_ms.load(Ordering::Relaxed)).expect("a four-digit year")
    }
}
