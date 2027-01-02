//! The portable interfaces. Application code depends on these and never on a cloud SDK.
//!
//! Every error is an [`InterfaceError`](crate::InterfaceError). After a `retryable` error a write
//! may or may not have happened, so callers must be able to repeat it.

use async_trait::async_trait;
use serde_json::Value;

use crate::{
    BlobPath, ErrorKind, Id, InterfaceError, Microusd, ModelOutcome, ModelRequest, NonEmptyText,
    QueryEstimate, QueryPage, QueryRequest, QueryStatus, Result, SpendContext, Timestamp,
};

/// A queue message must be smaller than this. Larger content travels as a blob path.
pub const MAX_MESSAGE_BYTES: usize = 200_000;

/// Largest KV value. DynamoDB's 400 KB item limit is the tightest of the targets, and the rest
/// is left for keys and bookkeeping.
pub const MAX_KV_VALUE_BYTES: usize = 350_000;

/// The limits of DynamoDB, which are the tightest. A key made of text that somebody else chose must stay below
/// them, see [`kv_keys::text_in_key`](crate::kv_keys::text_in_key).
pub const MAX_PARTITION_BYTES: usize = 2_048;
pub const MAX_SORT_BYTES: usize = 1_024;

#[async_trait]
pub trait BlobStore: Send + Sync {
    /// Writes a new object. Returns `conflict` if the path already holds one.
    async fn put_new(&self, path: &BlobPath, data: &[u8]) -> Result<()>;
    async fn get(&self, path: &BlobPath) -> Result<Vec<u8>>;
    /// Returns the bytes that exist in the range, so the result can be short or empty.
    async fn get_range(&self, path: &BlobPath, offset: u64, length: u64) -> Result<Vec<u8>>;
    /// Lists paths in ascending order. A page can hold fewer than `limit` paths and still have a
    /// next page.
    async fn list(&self, prefix: &str, page: Option<&str>, limit: usize) -> Result<BlobPage>;
    /// Succeeds if the object is already gone.
    async fn delete(&self, path: &BlobPath) -> Result<()>;
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BlobPage {
    pub paths: Vec<BlobPath>,
    pub next_page: Option<String>,
}

/// One queue. Messages can arrive twice, late and in any order.
#[async_trait]
pub trait Queue: Send + Sync {
    /// Returns `permanent` if the body is not smaller than [`MAX_MESSAGE_BYTES`].
    async fn send(&self, body: &str) -> Result<()>;
    /// Sends each body on its own and returns the ones that failed. An error means none were sent.
    async fn send_batch(&self, bodies: &[String]) -> Result<Vec<SendFailure>>;
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SendFailure {
    pub index: usize,
    pub error: InterfaceError,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Message {
    /// Same on every delivery of one message. Unique within a batch.
    pub message_id: String,
    pub body: String,
    /// Starts at 1.
    pub attempt: u32,
}

/// Where each message of a batch goes. Every message ID appears in exactly one list.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Disposition {
    pub succeeded: Vec<String>,
    pub retry: Vec<String>,
    pub dead_letter: Vec<String>,
}

impl Disposition {
    /// For a handler that takes its batch in parts.
    pub fn append(&mut self, part: Self) {
        self.succeeded.extend(part.succeeded);
        self.retry.extend(part.retry);
        self.dead_letter.extend(part.dead_letter);
    }

    /// An adapter retries the whole batch if this is false, so a faulty handler loses nothing.
    pub fn lists_each_once(&self, batch: &[Message]) -> bool {
        let listed = [&self.succeeded, &self.retry, &self.dead_letter];
        let mut listed: Vec<&str> = listed.into_iter().flatten().map(String::as_str).collect();
        let mut delivered: Vec<&str> = batch.iter().map(|m| m.message_id.as_str()).collect();
        listed.sort_unstable();
        delivered.sort_unstable();
        listed == delivered
    }
}

/// Application code that processes messages. The adapter calls it and applies the result.
#[async_trait]
pub trait Handler: Send + Sync {
    /// A batch may hold only one message.
    async fn handle(&self, messages: &[Message]) -> Disposition;
}

/// `partition` groups records that are queried together. `sort` orders them within it.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct KvKey {
    pub partition: String,
    pub sort: String,
}

impl KvKey {
    /// Every adapter checks this, so that a key that one of them refuses fails on all of them.
    pub fn require_valid(&self) -> Result<()> {
        let fits = |text: &str, limit: usize| (1..=limit).contains(&text.len());
        if fits(&self.partition, MAX_PARTITION_BYTES) && fits(&self.sort, MAX_SORT_BYTES) {
            return Ok(());
        }
        Err(InterfaceError::new(
            ErrorKind::Permanent,
            "a part of the key is empty or too large",
        ))
    }
}

pub fn require_small_value(value: &str) -> Result<()> {
    if value.len() > MAX_KV_VALUE_BYTES {
        let message = "value is too large";
        return Err(InterfaceError::new(ErrorKind::Permanent, message));
    }
    Ok(())
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KvRecord {
    pub key: KvKey,
    pub value: String,
    /// Opaque. Changes on every write.
    pub version: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KvPage {
    pub records: Vec<KvRecord>,
    pub next_page: Option<String>,
}

/// Every write touches one record. A record is gone at its `expires_at`, even if the database
/// removes it later. Values over [`MAX_KV_VALUE_BYTES`] and keys that are empty or too large are `permanent`
/// errors.
#[async_trait]
pub trait Kv: Send + Sync {
    async fn get(&self, key: &KvKey) -> Result<KvRecord>;
    /// Returns the new version, or `conflict` if the record exists.
    async fn put_if_absent(
        &self,
        key: &KvKey,
        value: &str,
        expires_at: Option<&Timestamp>,
    ) -> Result<String>;
    /// Replaces the value and the expiry, and returns the new version. Returns `conflict` if the
    /// current version is different or the record is gone.
    async fn compare_and_set(
        &self,
        key: &KvKey,
        expected_version: &str,
        value: &str,
        expires_at: Option<&Timestamp>,
    ) -> Result<String>;
    /// Returns records in ascending `sort` order. A page can hold fewer than `limit` records and
    /// still have a next page.
    async fn query(
        &self,
        partition: &str,
        sort_prefix: &str,
        page: Option<&str>,
        limit: usize,
    ) -> Result<KvPage>;
    /// Returns one entry per key, in the order of `keys`. A missing record is `None`.
    async fn batch_get(&self, keys: &[KvKey]) -> Result<Vec<Option<KvRecord>>>;
}

/// How many events of a group a rule has seen, and what became of them. A group is what the rule looks at together.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct GroupCounts {
    /// That count towards the least number.
    pub counting: u64,
    /// That can complete a match.
    pub completing: u64,
    /// How often a detector noted that everybody knows of the match.
    pub reports: u64,
}

/// Lets detectors that work at the same time add up what each of them finds.
#[async_trait]
pub trait RunningCounts: Send + Sync {
    /// Adds in one step, and returns the new counts. They are kept until `keep_until` at least. After an error they
    /// can have been added all the same, so a retry can make them too high, but never too low.
    async fn add(
        &self,
        group: &KvKey,
        more: GroupCounts,
        keep_until: &Timestamp,
    ) -> Result<GroupCounts>;
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AmountOfWork {
    pub waiting: u64,
    /// Somebody has taken it and not finished it, or it waits for its next try.
    pub in_work: u64,
}

/// Can say about how much there is to do.
#[async_trait]
pub trait Work: Send + Sync {
    async fn amount(&self) -> Result<AmountOfWork>;
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Copies {
    pub wanted: u64,
    /// How many have started.
    pub running: u64,
}

/// The programs of an installation, each of which can run in many copies.
#[async_trait]
pub trait Fleet: Send + Sync {
    async fn copies(&self, program: &str) -> Result<Copies>;
    /// Returns before they have started or stopped.
    async fn want(&self, program: &str, copies: u64) -> Result<()>;
}

/// Refuses a run that could cost more than its `max_cost_microusd`, and records what it costs.
#[async_trait]
pub trait QueryEngine: Send + Sync {
    async fn estimate(&self, request: &QueryRequest) -> Result<QueryEstimate>;
    async fn run(&self, request: &QueryRequest) -> Result<Id>;
    async fn status(&self, query_id: &Id) -> Result<QueryStatus>;
    /// Returns `retryable` while the query runs, and `permanent` if it failed or was cancelled.
    async fn results(&self, query_id: &Id, page: Option<&str>) -> Result<QueryPage>;
    /// Does nothing if the query already ended.
    async fn cancel(&self, query_id: &Id) -> Result<()>;
}

/// Refuses a call that could cost more than its `max_cost_microusd`, and records what it costs. A retryable
/// error means that no provider answered.
#[async_trait]
pub trait ModelGateway: Send + Sync {
    async fn complete(&self, request: &ModelRequest) -> Result<ModelOutcome>;
    /// Whether a model may answer the request. It spends nothing. Work that waits can stay where it is without
    /// one. As with `complete`, people hear of it if there is none.
    async fn can_ask(&self, request: &ModelRequest) -> Result<bool>;
}

/// What one paid call cost.
#[derive(Clone, Debug)]
pub struct Payment {
    pub cost: Microusd,
    /// The registered name of the model, if a model was paid.
    pub model_name: Option<NonEmptyText>,
}

impl From<Microusd> for Payment {
    fn from(cost: Microusd) -> Self {
        Self {
            cost,
            model_name: None,
        }
    }
}

/// Counts spending and alerts at the user's thresholds. It never stops work.
///
/// [`ModelGateway`] and [`QueryEngine`] call it. Other code has no reason to, unless it pays for
/// something else.
#[async_trait]
pub trait Budget: Send + Sync {
    /// Call it after each payment. A repeated call counts as another payment, which only makes an alert
    /// early. If it fails, the caller raises an alarm and keeps the result that it paid for.
    async fn record(&self, context: &SpendContext, payment: &Payment) -> Result<()>;
}

#[async_trait]
pub trait Secrets: Send + Sync {
    async fn get(&self, name: &str) -> Result<String>;
}

/// Posts JSON to an address that a person chose, or asks whether somebody is there.
#[async_trait]
pub trait Webhooks: Send + Sync {
    /// Succeeds only if the receiver accepted the body. After any error the receiver may still have it. No
    /// error names `url`, because whoever has the address can post to it.
    async fn post(&self, url: &str, authorization: Option<&str>, body: &Value) -> Result<()>;
    /// Succeeds only if somebody is there and has no problem. It sends nothing.
    async fn is_there(&self, url: &str) -> Result<()>;
}

pub trait Clock: Send + Sync {
    fn now(&self) -> Timestamp;
}
