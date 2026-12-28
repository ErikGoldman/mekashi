use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use serde_json::{Map, Value};

use super::Faults;
use crate::interfaces::{Budget, ModelGateway};
use crate::{
    Authorization, ErrorKind, InterfaceError, Microusd, ModelOutcome, ModelRequest, ModelTask,
    NonEmptyText, Result,
};

/// Returns planned outputs in order, task by task, after asking the budget.
pub struct FakeModelGateway {
    pub faults: Faults,
    budget: Arc<dyn Budget>,
    planned: Mutex<HashMap<ModelTask, VecDeque<PlannedOutput>>>,
    without_model: Mutex<HashSet<ModelTask>>,
    requests: Mutex<Vec<ModelRequest>>,
}

#[derive(Clone)]
struct PlannedOutput {
    output: Map<String, Value>,
    cost: Microusd,
}

impl FakeModelGateway {
    pub fn new(budget: Arc<dyn Budget>) -> Self {
        Self {
            faults: Faults::default(),
            budget,
            planned: Mutex::default(),
            without_model: Mutex::default(),
            requests: Mutex::default(),
        }
    }

    pub fn plan_output(&self, task: ModelTask, output: Map<String, Value>, cost: Microusd) {
        self.planned
            .lock()
            .unwrap()
            .entry(task)
            .or_default()
            .push_back(PlannedOutput { output, cost });
    }

    pub fn remove_models(&self, task: ModelTask) {
        self.without_model.lock().unwrap().insert(task);
    }

    /// Every request that reached a model, so a test can check what the model saw.
    pub fn requests(&self) -> Vec<ModelRequest> {
        self.requests.lock().unwrap().clone()
    }

    fn next_output(&self, request: &ModelRequest) -> Result<PlannedOutput> {
        self.requests.lock().unwrap().push(request.clone());
        self.planned
            .lock()
            .unwrap()
            .get_mut(&request.purpose)
            .and_then(VecDeque::pop_front)
            .ok_or_else(|| {
                InterfaceError::new(
                    ErrorKind::Permanent,
                    format!("no output planned for {}", request.purpose),
                )
            })
    }

    async fn complete_within_budget(&self, request: &ModelRequest) -> Result<ModelOutcome> {
        if self
            .without_model
            .lock()
            .unwrap()
            .contains(&request.purpose)
        {
            return Ok(ModelOutcome::NoUsableModel {
                reason: NonEmptyText::try_from("no model is assigned").expect("not empty"),
            });
        }
        let authorization = self
            .budget
            .authorize(&request.context, request.max_cost_microusd)
            .await?;
        let (hold_id, degraded_tier) = match authorization {
            Authorization::Full { hold_id } => (hold_id, None),
            Authorization::Degraded { hold_id, tier } => (hold_id, Some(tier)),
            Authorization::Defer { until } => return Ok(ModelOutcome::Deferred { until }),
            Authorization::Deny { reason } => return Ok(ModelOutcome::Denied { reason }),
        };
        let answer = self.next_output(request);
        let cost = answer.as_ref().map_or(Microusd(0), |planned| planned.cost);
        self.budget.settle(&hold_id, cost).await?;
        Ok(ModelOutcome::Completed {
            output: answer?.output,
            cost_microusd: cost,
            degraded_tier,
        })
    }
}

#[async_trait]
impl ModelGateway for FakeModelGateway {
    async fn complete(&self, request: &ModelRequest) -> Result<ModelOutcome> {
        self.faults
            .around("model.complete", self.complete_within_budget(request))
            .await
    }
}
