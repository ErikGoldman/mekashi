use std::sync::Arc;

use async_trait::async_trait;
use serde_json::{Value, json};
use siem_contracts::interfaces::{Budget, ModelGateway, QueryEngine};
use siem_contracts::testing::suite::{
    ADAPTER_SCENARIOS, Operations, arg, memory_target, run_scenarios,
};
use siem_contracts::testing::{FakeBudget, FakeDecisionProgram, FakeModelGateway, FakeQueryEngine};
use siem_contracts::{Id, Microusd, QueryEstimate, Result};

const GATEWAY_SCENARIOS: &str = include_str!("../../../suite/gateways.json");

#[tokio::test]
async fn fakes_pass_the_adapter_scenarios() {
    run_scenarios(ADAPTER_SCENARIOS, memory_target).await;
}

#[tokio::test]
async fn fakes_pass_the_gateway_scenarios() {
    run_scenarios(GATEWAY_SCENARIOS, GatewayTarget::new).await;
}

struct GatewayTarget {
    budget: Arc<FakeBudget>,
    query: FakeQueryEngine,
    model: FakeModelGateway,
}

impl GatewayTarget {
    fn new() -> Self {
        let budget = Arc::new(FakeBudget::default());
        Self {
            query: FakeQueryEngine::new(budget.clone()),
            model: FakeModelGateway::new(budget.clone()),
            budget,
        }
    }

    async fn all_rows(&self, query_id: &Id) -> Result<Value> {
        let mut rows = Vec::new();
        let mut page = None;
        loop {
            let next = self
                .query
                .results(
                    query_id,
                    page.as_ref()
                        .map(|token: &siem_contracts::NonEmptyText| token.as_str()),
                )
                .await?;
            rows.extend(next.rows);
            page = next.next_page;
            if page.is_none() {
                return Ok(json!(rows));
            }
        }
    }
}

fn estimate(args: &Value) -> QueryEstimate {
    QueryEstimate {
        scanned_bytes: arg(args, "scanned_bytes"),
        cost_microusd: arg(args, "cost"),
    }
}

fn whole<T: serde::de::DeserializeOwned>(args: &Value) -> T {
    serde_json::from_value(args.clone()).expect("a valid request")
}

#[async_trait]
impl Operations for GatewayTarget {
    async fn call(&self, op: &str, args: Value) -> Result<Value> {
        let args = &args;
        Ok(match op {
            "budget.record" => json!(
                self.budget
                    .record(&arg(args, "context"), &arg::<Microusd>(args, "cost").into())
                    .await?
            ),
            "budget.spent" => json!(self.budget.spent()),
            "query.given_result" => json!(self.query.plan_result(
                &arg::<String>(args, "sql"),
                arg(args, "columns"),
                &arg::<Vec<Vec<Value>>>(args, "rows"),
                arg(args, "rows_per_page"),
                estimate(args),
            )),
            "query.given_endless" => json!(
                self.query
                    .plan_endless(&arg::<String>(args, "sql"), estimate(args))
            ),
            "query.estimate" => json!(self.query.estimate(&whole(args)).await?),
            "query.run" => json!(self.query.run(&whole(args)).await?),
            "query.status" => json!(self.query.status(&arg(args, "query_id")).await?),
            "query.results" => self.all_rows(&arg(args, "query_id")).await?,
            "query.cancel" => json!(self.query.cancel(&arg(args, "query_id")).await?),
            "model.given_output" => json!(self.model.plan_output(
                arg(args, "task"),
                arg(args, "output"),
                arg(args, "cost")
            )),
            "model.remove_models" => json!(self.model.remove_models(arg(args, "task"))),
            "model.complete" => json!(self.model.complete(&whole(args)).await?),
            "model.request_count" => json!(self.model.requests().len()),
            "faults.fail_next" => {
                let operation: String = arg(args, "operation");
                let faults = match operation
                    .split_once('.')
                    .expect("an op like model.complete")
                    .0
                {
                    "budget" => &self.budget.faults,
                    "query" => &self.query.faults,
                    "model" => &self.model.faults,
                    _ => panic!("cannot inject a fault into {operation}"),
                };
                json!(faults.fail_next(&operation, arg(args, "kind"), arg(args, "timing")))
            }
            _ => panic!("unknown operation {op}"),
        })
    }
}

#[tokio::test]
async fn a_fake_decision_program_fails_when_no_answer_is_planned() {
    use siem_contracts::decisions::{
        DecisionProgram, InboxCleanup, InboxDecision, InboxFacts, ProgramFailure,
    };
    let program = FakeDecisionProgram::<InboxCleanup>::default();
    let question = InboxFacts {
        now: 0,
        written_day: 0,
        keep_days: 1,
        path: vec![],
        finished_path: vec![],
    };
    let answer = InboxDecision::Keep;
    program.answer_next(answer);

    assert_eq!(program.ask(&question).await, Ok(answer));
    assert_eq!(program.ask(&question).await, Err(ProgramFailure::Stopped));
    assert_eq!(program.questions(), [question.clone(), question]);
}
