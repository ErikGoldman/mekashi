use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use fastrand::Rng;
use score::{CaseStatuses, case_status};
use serde_json::json;
use siem_contracts::interfaces::{BlobStore, Clock, ModelGateway, QueryEngine, Queue};
use siem_contracts::testing::{Chaos, Coverage, Faults, Faulty};
use siem_contracts::{
    Alert, CaseRequest, ErrorKind, Id, InterfaceError, Microusd, ModelOutcome, ModelRequest,
    QueryEstimate, QueryPage, QueryRequest, QueryStatus, Report, ReportStatus, Result, Sha256,
    SupportedClaim, TraceId,
};

use super::{HOUR_MS, WAIT_MS, World, case, completed, sent, verdict};
use crate::results::QueryResult;
use crate::{CASE_LIMIT, CaseIntake, Investigator, waiting_case_ids};

const ONE_QUESTION: u64 = 1_000_000;

/// What each case has cost, by its trace.
#[derive(Default)]
struct Bill(Mutex<BTreeMap<TraceId, u64>>);

impl Bill {
    fn pay(&self, trace_id: &TraceId, cost: u64) {
        *self.0.lock().unwrap().entry(trace_id.clone()).or_default() += cost;
    }
}

/// Answers at random, and often wrongly.
struct RandomModel {
    random: Mutex<Rng>,
    bill: Arc<Bill>,
    world: Arc<World>,
    /// When each case was asked about, and what its entities were.
    asked: Mutex<Vec<(TraceId, i64, String)>>,
}

#[async_trait]
impl ModelGateway for RandomModel {
    async fn complete(&self, request: &ModelRequest) -> Result<ModelOutcome> {
        tokio::task::yield_now().await;
        let mut random = self.random.lock().unwrap();
        let trace_id = &request.context.trace_id;
        self.asked.lock().unwrap().push((
            trace_id.clone(),
            self.world.clock.now().unix_ms().unwrap(),
            request.input.untrusted[0].content.clone(),
        ));
        let cost = random.u64(0..=*request.max_cost_microusd);
        let results = |random: &mut Rng| {
            let count = random.usize(0..3);
            (0..count).map(|_| random.u32(0..6)).collect::<Vec<_>>()
        };
        let next = match random.u32(0..8) {
            0..=2 => json!({ "action": "query", "purpose": "", "sql": "SELECT 1" }),
            3 => json!({ "action": "go_deeper", "reason": "" }),
            4..=5 => {
                let cause = random
                    .bool()
                    .then(|| json!({ "claim": "c", "results": results(&mut random) }));
                json!({
                    "action": "report", "root_cause": cause, "confidence": "low", "next_step": "n",
                    "evidence": [{ "claim": "e", "results": results(&mut random) }],
                })
            }
            6 => json!({ "action": "unknown" }),
            _ => {
                let reason = "no model is there".parse().unwrap();
                return Ok(ModelOutcome::NoUsableModel { reason });
            }
        };
        self.bill.pay(trace_id, cost);
        Ok(completed(next, cost))
    }

    async fn can_ask(&self, _: &ModelRequest) -> Result<bool> {
        Ok(true)
    }
}

/// Every query ends at once, some of them without a result.
struct RandomEngine {
    random: Mutex<Rng>,
    bill: Arc<Bill>,
    ended: Mutex<HashMap<Id, QueryStatus>>,
}

#[async_trait]
impl QueryEngine for RandomEngine {
    async fn estimate(&self, _: &QueryRequest) -> Result<QueryEstimate> {
        unreachable!("an investigation limits the cost instead")
    }

    async fn run(&self, request: &QueryRequest) -> Result<Id> {
        let mut random = self.random.lock().unwrap();
        let cost = random.u64(0..=*request.max_cost_microusd);
        let status = match random.u32(0..5) {
            0 => return Err(InterfaceError::new(ErrorKind::Permanent, "refused")),
            1 => QueryStatus::Failed {
                error: "failed".parse().unwrap(),
            },
            _ => QueryStatus::Succeeded {
                cost_microusd: Microusd(cost),
            },
        };
        self.bill.pay(&request.context.trace_id, cost);
        let id: Id = format!("{:032x}", random.u128(..)).parse().unwrap();
        self.ended.lock().unwrap().insert(id.clone(), status);
        Ok(id)
    }

    async fn status(&self, query_id: &Id) -> Result<QueryStatus> {
        Ok(self.ended.lock().unwrap()[query_id].clone())
    }

    async fn results(&self, _: &Id, _: Option<&str>) -> Result<QueryPage> {
        Ok(QueryPage {
            columns: vec!["one".to_owned()],
            rows: vec![vec![json!(1)]],
            next_page: None,
        })
    }

    async fn cancel(&self, _: &Id) -> Result<()> {
        Ok(())
    }
}

struct Parts {
    world: Arc<World>,
    model: Arc<RandomModel>,
    engine: Arc<RandomEngine>,
}

impl Parts {
    fn investigator(&self, chaos: &Arc<Chaos>) -> Investigator {
        let world = &self.world;
        Investigator {
            kv: disturbed(&world.kv, chaos, "kv"),
            blobs: disturbed(&world.blobs, chaos, "blobs"),
            models: disturbed(&self.model, chaos, "model"),
            queries: disturbed(&self.engine, chaos, "engine"),
            case_history: disturbed(&world.case_history, chaos, "case_history"),
            alerts: disturbed(&world.alerts, chaos, "alerts"),
            ..world.investigator()
        }
    }

    async fn investigate(&self, chaos: &Arc<Chaos>) {
        let investigator = self.investigator(chaos);
        tokio::select! {
            biased;
            () = chaos.crashed() => {}
            _ = investigator.investigate_waiting() => {}
        }
    }

    async fn take_requests(&self, chaos: &Arc<Chaos>) {
        let intake = CaseIntake {
            kv: disturbed(&self.world.kv, chaos, "kv"),
            statuses: CaseStatuses {
                kv: disturbed(&self.world.kv, chaos, "kv"),
                case_history: disturbed(&self.world.case_history, chaos, "case_history"),
                ..self.world.statuses()
            },
            ..self.world.intake()
        };
        tokio::select! {
            biased;
            () = chaos.crashed() => {}
            _ = self.world.case_requests.deliver(&intake, 3) => {}
        }
    }
}

/// Closes a case, and returns the signals that the person saw.
async fn close(world: &World, number: u64) -> Vec<Sha256> {
    let request = case(number, &[0]);
    let status = case_status(&*world.kv, &request.case_id).await.unwrap();
    let Some(status) = status else {
        return Vec::new();
    };
    let verdict = verdict(&request, status.changes, &world.clock.now());
    world.statuses().judge(&verdict).await.unwrap();
    status.signal_ids().to_vec()
}

fn disturbed<T>(inner: &Arc<T>, chaos: &Arc<Chaos>, name: &str) -> Arc<Faulty<T>> {
    let faults = Faults::random(chaos.clone(), name);
    Arc::new(Faulty::with_faults(inner.clone(), faults))
}

/// Two investigators work on the same cases, people close some, and any call can fail, crash or take long.
#[tokio::test]
async fn no_change_is_missed_no_case_costs_too_much_and_every_claim_has_evidence() {
    for seed in 0..100 {
        run(seed).await;
    }
}

async fn run(seed: u64) {
    let mut random = Rng::with_seed(seed);
    let world = Arc::new(World::new());
    let bill = Arc::new(Bill::default());
    let parts = Parts {
        model: Arc::new(RandomModel {
            random: Mutex::new(random.fork()),
            bill: bill.clone(),
            world: world.clone(),
            asked: Mutex::default(),
        }),
        engine: Arc::new(RandomEngine {
            random: Mutex::new(random.fork()),
            bill: bill.clone(),
            ended: Mutex::default(),
        }),
        world: world.clone(),
    };
    let mut requests = Vec::new();
    let mut seen_by_people = Vec::new();
    for signal in 0..20 {
        if random.bool() {
            let request = case(random.u64(0..3), &[signal]);
            let body = serde_json::to_string(&request).unwrap();
            world.case_requests.send(&body).await.unwrap();
            requests.push(request);
        }
        world.case_requests.duplicate_one(&mut random);
        if random.u32(0..4) == 0 {
            seen_by_people.extend(close(&world, random.u64(0..3)).await);
        }
        let chaos: [Arc<Chaos>; 3] =
            std::array::from_fn(|_| Arc::new(Chaos::new(random.u64(..), 25, Coverage::default())));
        tokio::join!(
            parts.take_requests(&chaos[0]),
            parts.investigate(&chaos[1]),
            parts.investigate(&chaos[2])
        );
        world.clock.advance_ms(random.i64(0..HOUR_MS));
    }
    let calm = Arc::new(Chaos::new(0, 0, Coverage::default()));
    world.case_requests.resend_dead_letters();
    while world.case_requests.waiting() > 0 {
        parts.take_requests(&calm).await;
    }
    // Without a model there is nothing to report, so some need another try.
    for _ in 0..50 {
        world.clock.advance_ms(HOUR_MS + WAIT_MS);
        parts.investigate(&calm).await;
    }
    let waiting = waiting_case_ids(&*world.kv).await.unwrap();
    assert!(waiting.is_empty(), "seed {seed}: {waiting:?}");
    check_costs(&bill, seed);
    check_times(&parts, seed);
    requests.retain(|request| !seen_by_people.contains(&request.signal_ids[0]));
    check_changes(&parts, &requests, seed).await;
    check_reports(&world, seed).await;
}

fn check_costs(bill: &Bill, seed: u64) {
    for (trace_id, cost) in &*bill.0.lock().unwrap() {
        assert!(*cost <= *CASE_LIMIT, "seed {seed}: {cost} for {trace_id:?}");
    }
}

/// The clock stands still while a case is investigated, so each moment is another investigation.
fn check_times(parts: &Parts, seed: u64) {
    let mut last: BTreeMap<TraceId, i64> = BTreeMap::new();
    for (trace_id, time, _) in &*parts.model.asked.lock().unwrap() {
        if let Some(before) = last.insert(trace_id.clone(), *time) {
            let is_far = before == *time || time - before >= HOUR_MS;
            assert!(is_far, "seed {seed}: {before} and {time}");
        }
    }
}

/// Whoever still had money heard of each change that no person saw.
async fn check_changes(parts: &Parts, requests: &[CaseRequest], seed: u64) {
    let asked = parts.model.asked.lock().unwrap().clone();
    for request in requests {
        let entity = format!("\"{}\"", request.entities[0].value.as_str());
        let heard = asked
            .iter()
            .any(|(trace_id, _, about)| *trace_id == request.trace_id && about.contains(&entity));
        let has_money = parts.world.spent(request).await + ONE_QUESTION <= *CASE_LIMIT;
        assert!(heard || !has_money, "seed {seed}: {entity}");
    }
}

async fn check_reports(world: &World, seed: u64) {
    let mut found = 0;
    let paths = world.blobs.list("reports/", None, 100_000).await.unwrap();
    for path in paths.paths {
        if !path.ends_with("/report.json") {
            continue;
        }
        let report: Report =
            serde_json::from_slice(&world.blobs.get(&path).await.unwrap()).unwrap();
        found += 1;
        let is_finished = report.status != ReportStatus::Unfinished;
        assert!(is_finished || report.evidence.is_empty(), "seed {seed}");
        let has_cause = report.status == ReportStatus::RootCauseFound;
        assert_eq!(report.root_cause.is_some(), has_cause, "seed {seed}");
        for claim in report.root_cause.iter().chain(&report.evidence) {
            check_claim(world, claim).await;
        }
    }
    let told: Vec<Alert> = sent(&world.alerts).await;
    assert!(!told.is_empty() && told.len() <= found, "seed {seed}");
}

async fn check_claim(world: &World, claim: &SupportedClaim) {
    for evidence in claim.queries.iter() {
        let saved = world.blobs.get(&evidence.result_path).await.unwrap();
        let saved: QueryResult = serde_json::from_slice(&saved).unwrap();
        assert_eq!(saved.sql, evidence.query);
    }
}
