use std::sync::Arc;

use async_trait::async_trait;
use siem_contracts::interfaces::{Budget, GroupCounts, KvKey, RunningCounts};
use siem_contracts::{Result, Stage, Timestamp};

use crate::unrecorded_costs::UnrecordedCosts;

const A_MILLION: u64 = 1_000_000;

/// Running counts in a database that wants money for each change.
pub struct PaidCounts {
    counts: Arc<dyn RunningCounts>,
    budget: Arc<dyn Budget>,
    microusd_per_million: u64,
    unrecorded: UnrecordedCosts,
}

impl PaidCounts {
    /// `microusd_per_million` is the price of a million changes.
    pub fn new(
        counts: Arc<dyn RunningCounts>,
        budget: Arc<dyn Budget>,
        microusd_per_million: u64,
    ) -> Self {
        Self {
            counts,
            budget,
            microusd_per_million,
            unrecorded: UnrecordedCosts::new(Stage::RunningCounts, A_MILLION),
        }
    }
}

#[async_trait]
impl RunningCounts for PaidCounts {
    async fn add(
        &self,
        group: &KvKey,
        more: GroupCounts,
        keep_until: &Timestamp,
    ) -> Result<GroupCounts> {
        // One that fails can cost the same. And if the cost cannot be recorded, the detection goes on.
        let paid = self
            .unrecorded
            .add(self.microusd_per_million, &*self.budget);
        if let Err(error) = paid.await {
            tracing::error!(%error, "what the running counts cost was not recorded");
        }
        self.counts.add(group, more, keep_until).await
    }
}
