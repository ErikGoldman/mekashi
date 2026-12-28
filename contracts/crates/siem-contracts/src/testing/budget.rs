use std::collections::{HashMap, VecDeque};
use std::sync::Mutex;

use async_trait::async_trait;

use super::Faults;
use crate::interfaces::Budget;
use crate::{
    Authorization, DegradedTier, ErrorKind, Id, InterfaceError, Microusd, NonEmptyText, Result,
    Settlement, SpendContext, Timestamp,
};

/// Says yes in full unless told otherwise. It does no budget arithmetic, which is the job of the
/// verified core.
#[derive(Default)]
pub struct FakeBudget {
    pub faults: Faults,
    state: Mutex<BudgetState>,
}

#[derive(Default)]
struct BudgetState {
    planned: VecDeque<PlannedAnswer>,
    holds: HashMap<Id, Hold>,
    unsettled_by_request: HashMap<Id, Authorization>,
}

enum PlannedAnswer {
    Degraded(DegradedTier),
    Defer(Timestamp),
    Deny(NonEmptyText),
}

struct Hold {
    request_id: Id,
    max_cost: Microusd,
    settled: Option<(Microusd, Settlement)>,
}

impl FakeBudget {
    pub fn degrade_next(&self, tier: DegradedTier) {
        self.plan(PlannedAnswer::Degraded(tier));
    }

    pub fn defer_next(&self, until: Timestamp) {
        self.plan(PlannedAnswer::Defer(until));
    }

    pub fn deny_next(&self, reason: NonEmptyText) {
        self.plan(PlannedAnswer::Deny(reason));
    }

    /// Total actual cost of all settled holds.
    pub fn spent(&self) -> Microusd {
        let state = self.state.lock().unwrap();
        let settled = state.holds.values().filter_map(|hold| hold.settled);
        Microusd(settled.map(|(cost, _)| *cost).sum())
    }

    pub fn unsettled_holds(&self) -> usize {
        self.state.lock().unwrap().unsettled_by_request.len()
    }

    fn plan(&self, answer: PlannedAnswer) {
        self.state.lock().unwrap().planned.push_back(answer);
    }
}

impl BudgetState {
    fn authorize(&mut self, context: &SpendContext, max_cost: Microusd) -> Authorization {
        if let Some(existing) = self.unsettled_by_request.get(&context.request_id) {
            return existing.clone();
        }
        let hold_id = Id::try_from(format!("hold-{}", self.holds.len() + 1)).expect("a valid ID");
        let authorization = match self.planned.pop_front() {
            Some(PlannedAnswer::Defer(until)) => return Authorization::Defer { until },
            Some(PlannedAnswer::Deny(reason)) => return Authorization::Deny { reason },
            Some(PlannedAnswer::Degraded(tier)) => Authorization::Degraded {
                hold_id: hold_id.clone(),
                tier,
            },
            None => Authorization::Full {
                hold_id: hold_id.clone(),
            },
        };
        self.holds.insert(
            hold_id,
            Hold {
                request_id: context.request_id.clone(),
                max_cost,
                settled: None,
            },
        );
        self.unsettled_by_request
            .insert(context.request_id.clone(), authorization.clone());
        authorization
    }

    fn settle(&mut self, hold_id: &Id, actual_cost: Microusd) -> Result<Settlement> {
        let hold = self
            .holds
            .get_mut(hold_id)
            .ok_or_else(|| InterfaceError::new(ErrorKind::NotFound, hold_id.as_str()))?;
        if let Some((_, settlement)) = hold.settled {
            return Ok(settlement);
        }
        let settlement = if actual_cost > hold.max_cost {
            Settlement::Overrun
        } else {
            Settlement::Settled
        };
        hold.settled = Some((actual_cost, settlement));
        self.unsettled_by_request.remove(&hold.request_id);
        Ok(settlement)
    }
}

#[async_trait]
impl Budget for FakeBudget {
    async fn authorize(&self, context: &SpendContext, max_cost: Microusd) -> Result<Authorization> {
        self.faults
            .around("budget.authorize", async {
                Ok(self.state.lock().unwrap().authorize(context, max_cost))
            })
            .await
    }

    async fn settle(&self, hold_id: &Id, actual_cost: Microusd) -> Result<Settlement> {
        self.faults
            .around("budget.settle", async {
                self.state.lock().unwrap().settle(hold_id, actual_cost)
            })
            .await
    }
}
