use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use serde_json::{Map, Value};

use super::Faults;
use super::budget::{record_or_raise_alarm, refuse_above_limit};
use crate::interfaces::{Budget, ModelGateway};
use crate::{
    ErrorKind, InterfaceError, Microusd, ModelOutcome, ModelRequest, ModelTask, NonEmptyText,
    Result, WebPage,
};

/// Returns planned outputs in order, task by task, and records their cost.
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
    pages: Vec<WebPage>,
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
        self.plan_output_with_pages(task, output, Vec::new(), cost);
    }

    /// As if the model had opened these pages of the web.
    pub fn plan_output_with_pages(
        &self,
        task: ModelTask,
        output: Map<String, Value>,
        pages: Vec<WebPage>,
        cost: Microusd,
    ) {
        self.planned
            .lock()
            .unwrap()
            .entry(task)
            .or_default()
            .push_back(PlannedOutput {
                output,
                pages,
                cost,
            });
    }

    pub fn remove_models(&self, task: ModelTask) {
        self.without_model.lock().unwrap().insert(task);
    }

    /// Every request that reached a model, so a test can check what the model saw.
    pub fn requests(&self) -> Vec<ModelRequest> {
        self.requests.lock().unwrap().clone()
    }

    fn next_output(&self, request: &ModelRequest) -> Result<PlannedOutput> {
        let mut planned = self.planned.lock().unwrap();
        let outputs = planned.entry(request.purpose).or_default();
        let next = outputs.pop_front().ok_or_else(|| {
            InterfaceError::new(
                ErrorKind::Permanent,
                format!("no output planned for {}", request.purpose),
            )
        })?;
        refuse_above_limit(next.cost, request.max_cost_microusd)?;
        self.requests.lock().unwrap().push(request.clone());
        Ok(next)
    }

    fn has_model(&self, task: ModelTask) -> bool {
        !self.without_model.lock().unwrap().contains(&task)
    }

    async fn complete_and_record(&self, request: &ModelRequest) -> Result<ModelOutcome> {
        if !self.has_model(request.purpose) {
            return Ok(ModelOutcome::NoUsableModel {
                reason: NonEmptyText::try_from("no model is assigned").expect("not empty"),
            });
        }
        let PlannedOutput {
            output,
            pages,
            cost,
        } = self.next_output(request)?;
        record_or_raise_alarm(&*self.budget, &request.context, cost).await;
        Ok(ModelOutcome::Completed {
            model_id: "planned".parse().expect("not empty"),
            output,
            pages,
            cost_microusd: cost,
        })
    }
}

#[async_trait]
impl ModelGateway for FakeModelGateway {
    async fn complete(&self, request: &ModelRequest) -> Result<ModelOutcome> {
        self.faults
            .around("model.complete", self.complete_and_record(request))
            .await
    }

    async fn can_ask(&self, request: &ModelRequest) -> Result<bool> {
        self.faults
            .around("model.can_ask", async {
                Ok(self.has_model(request.purpose))
            })
            .await
    }
}
