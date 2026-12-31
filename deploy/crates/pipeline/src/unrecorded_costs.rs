use std::sync::atomic::{AtomicU64, Ordering::Relaxed};

use siem_contracts::interfaces::Budget;
use siem_contracts::{Id, Microusd, Result, SpendContext, Stage, TraceId};
use uuid::Uuid;

/// Smaller amounts wait. To count a cost takes two programs, and what they cost must not start them again and again.
const LEAST_AMOUNT: Microusd = Microusd(100_000);

/// Adds up many tiny costs, and records them together. What was not recorded yet is lost with the process.
pub(crate) struct UnrecordedCosts {
    stage: Stage,
    /// How many parts are a millionth of a dollar.
    parts_per_microusd: u64,
    parts: AtomicU64,
}

impl UnrecordedCosts {
    pub fn new(stage: Stage, parts_per_microusd: u64) -> Self {
        Self {
            stage,
            parts_per_microusd,
            parts: AtomicU64::new(0),
        }
    }

    /// After an error the amount waits for the next call.
    pub async fn add(&self, parts: u64, budget: &dyn Budget) -> Result<()> {
        self.parts.fetch_add(parts, Relaxed);
        let Some(cost) = self.take_if_enough() else {
            return Ok(());
        };
        let recorded = budget.record(&self.context(), &cost.into()).await;
        if recorded.is_err() {
            let parts = u64::from(cost) * self.parts_per_microusd;
            self.parts.fetch_add(parts, Relaxed);
        }
        recorded
    }

    /// Only one of several callers at the same time gets the amount.
    fn take_if_enough(&self) -> Option<Microusd> {
        let cost_of = |parts| Microusd(parts / self.parts_per_microusd);
        let rest =
            |parts| (cost_of(parts) >= LEAST_AMOUNT).then_some(parts % self.parts_per_microusd);
        let before = self.parts.try_update(Relaxed, Relaxed, rest);
        before.ok().map(cost_of)
    }

    fn context(&self) -> SpendContext {
        let id = Uuid::new_v4();
        SpendContext {
            request_id: Id::try_from(id.to_string()).expect("hex digits and hyphens"),
            source_id: None,
            stage: self.stage,
            trace_id: TraceId::try_from(id.simple().to_string()).expect("hex digits"),
        }
    }
}
