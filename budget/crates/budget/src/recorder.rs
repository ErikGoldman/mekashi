use std::sync::Arc;

use async_trait::async_trait;
use siem_contracts::interfaces::{Budget, Clock, Payment, Queue};
use siem_contracts::{CostLogEntry, Id, Result, SchemaVersion, SpendContext};
use uuid::Uuid;

/// Hands each cost to the [`CostCounter`](crate::CostCounter) through a queue. So whoever paid does not
/// wait for others who count at the same time, and nothing is lost once the queue has it.
pub struct CostRecorder {
    pub costs: Arc<dyn Queue>,
    pub clock: Arc<dyn Clock>,
}

#[async_trait]
impl Budget for CostRecorder {
    async fn record(&self, context: &SpendContext, payment: &Payment) -> Result<()> {
        let entry = CostLogEntry {
            schema_version: SchemaVersion::try_from(1).expect("version 1 exists"),
            trace_id: context.trace_id.clone(),
            cost_id: Id::try_from(Uuid::new_v4().to_string()).expect("hex digits and hyphens"),
            request_id: context.request_id.clone(),
            stage: context.stage,
            source_id: context.source_id.clone(),
            spent_at: self.clock.now(),
            cost_microusd: payment.cost,
            model_name: payment.model_name.clone(),
        };
        let message = serde_json::to_string(&entry).expect("a cost is valid JSON");
        self.costs.send(&message).await
    }
}
