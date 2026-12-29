use std::sync::Mutex;

use async_trait::async_trait;

use super::Faults;
use crate::interfaces::{Budget, Payment};
use crate::{ErrorKind, InterfaceError, Microusd, Result, SpendContext};

/// Adds up what was spent. It sends no alerts.
#[derive(Default)]
pub struct FakeBudget {
    pub faults: Faults,
    spent: Mutex<u64>,
}

impl FakeBudget {
    pub fn spent(&self) -> Microusd {
        Microusd(*self.spent.lock().unwrap())
    }
}

#[async_trait]
impl Budget for FakeBudget {
    async fn record(&self, _context: &SpendContext, payment: &Payment) -> Result<()> {
        self.faults
            .around("budget.record", async {
                *self.spent.lock().unwrap() += *payment.cost;
                Ok(())
            })
            .await
    }
}

pub(super) fn refuse_above_limit(cost: Microusd, max_cost: Microusd) -> Result<()> {
    if cost > max_cost {
        return Err(InterfaceError::new(
            ErrorKind::Permanent,
            "the call could cost more than its limit",
        ));
    }
    Ok(())
}

/// The money is already spent, so a failure here must not lose the result.
pub(super) async fn record_or_raise_alarm(
    budget: &dyn Budget,
    context: &SpendContext,
    cost: Microusd,
) {
    if let Err(error) = budget.record(context, &cost.into()).await {
        eprintln!("alarm: a cost was not recorded: {error}");
    }
}
