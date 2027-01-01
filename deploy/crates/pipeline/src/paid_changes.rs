use std::sync::Arc;

use async_trait::async_trait;
use siem_contracts::interfaces::{Budget, GroupCounts, Kv, KvKey, KvPage, KvRecord, RunningCounts};
use siem_contracts::{Result, Stage, Timestamp};

use crate::unrecorded_costs::UnrecordedCosts;

const A_MILLION: u64 = 1_000_000;
/// A change that writes more costs as much as several.
const BYTES_PER_CHANGE: usize = 1_024;

/// The running counts and the notes of the detectors, in a database that wants money for each change.
pub struct PaidChanges<D> {
    database: Arc<D>,
    budget: Arc<dyn Budget>,
    microusd_per_million: u64,
    unrecorded: UnrecordedCosts,
}

impl<D> PaidChanges<D> {
    /// `microusd_per_million` is the price of a million changes.
    pub fn new(database: Arc<D>, budget: Arc<dyn Budget>, microusd_per_million: u64) -> Self {
        Self {
            database,
            budget,
            microusd_per_million,
            unrecorded: UnrecordedCosts::new(Stage::RunningCounts, A_MILLION),
        }
    }

    /// A change that fails can cost the same. And if the cost cannot be recorded, the detection goes on.
    async fn pay_for(&self, bytes: usize) {
        let changes = bytes.div_ceil(BYTES_PER_CHANGE).max(1) as u64;
        let price = changes * self.microusd_per_million;
        if let Err(error) = self.unrecorded.add(price, &*self.budget).await {
            tracing::error!(%error, "what the running counts cost was not recorded");
        }
    }
}

#[async_trait]
impl<D: RunningCounts> RunningCounts for PaidChanges<D> {
    async fn add(
        &self,
        group: &KvKey,
        more: GroupCounts,
        keep_until: &Timestamp,
    ) -> Result<GroupCounts> {
        self.pay_for(0).await;
        self.database.add(group, more, keep_until).await
    }
}

#[async_trait]
impl<D: Kv> Kv for PaidChanges<D> {
    async fn get(&self, key: &KvKey) -> Result<KvRecord> {
        self.database.get(key).await
    }

    async fn put_if_absent(
        &self,
        key: &KvKey,
        value: &str,
        expires_at: Option<&Timestamp>,
    ) -> Result<String> {
        self.pay_for(value.len()).await;
        self.database.put_if_absent(key, value, expires_at).await
    }

    async fn compare_and_set(
        &self,
        key: &KvKey,
        expected_version: &str,
        value: &str,
        expires_at: Option<&Timestamp>,
    ) -> Result<String> {
        self.pay_for(value.len()).await;
        let change = self
            .database
            .compare_and_set(key, expected_version, value, expires_at);
        change.await
    }

    async fn query(
        &self,
        partition: &str,
        sort_prefix: &str,
        page: Option<&str>,
        limit: usize,
    ) -> Result<KvPage> {
        self.database
            .query(partition, sort_prefix, page, limit)
            .await
    }

    async fn batch_get(&self, keys: &[KvKey]) -> Result<Vec<Option<KvRecord>>> {
        self.database.batch_get(keys).await
    }
}
