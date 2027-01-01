//! What an investigation finds in the lab, and what must be known about every case in the end.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use investigate::{CASE_LIMIT, QueryResult, newest_report, waiting_case_ids};
use model_gateway::Question;
use score::ScoreReader;
use serde_json::{Value, json};
use siem_contracts::identity::sha256;
use siem_contracts::interfaces::{BlobStore, QueryEngine};
use siem_contracts::table_parts::TablePart;
use siem_contracts::{
    AlertKind, ErrorKind, Id, InterfaceError, Microusd, QueryEstimate, QueryPage, QueryRequest,
    QueryStatus, Report, Result, TableName, UntrustedContent,
};
use storage::testing::MemoryTables;

use crate::journal::InvestigationStep;
use crate::judging::needs_report;
use crate::{HOUR_MS, World};

/// So much that a case reaches its limit after a few questions.
pub const COST_OF_A_STEP: u64 = 500_000;

/// Finds the signals that a query names. Any other query finds one row. It loses sight of some queries, so that the
/// investigator has to cancel them.
pub struct QueriesInTheLab {
    tables: Arc<MemoryTables>,
    pages: Mutex<BTreeMap<Id, QueryPage>>,
}

impl QueriesInTheLab {
    pub fn new(tables: Arc<MemoryTables>) -> Self {
        Self {
            tables,
            pages: Mutex::default(),
        }
    }

    fn rows(&self, sql: &str) -> Vec<Vec<Value>> {
        if !sql.contains("FROM signals") {
            return vec![vec!["something".into()]];
        }
        let signals = self
            .tables
            .rows(TablePart::first_of(TableName::Signals))
            .into_iter();
        let ids = signals.map(|signal| signal["signal_id"].clone());
        ids.filter(|id| sql.contains(id.as_str().unwrap()))
            .map(|id| vec![id])
            .collect()
    }
}

#[async_trait]
impl QueryEngine for QueriesInTheLab {
    async fn estimate(&self, _: &QueryRequest) -> Result<QueryEstimate> {
        Ok(QueryEstimate {
            cost_microusd: Microusd(0),
            scanned_bytes: 0,
        })
    }

    async fn run(&self, request: &QueryRequest) -> Result<Id> {
        let mut pages = self.pages.lock().unwrap();
        let query_id: Id = format!("query-{}", pages.len()).parse().unwrap();
        let page = QueryPage {
            columns: vec!["found".to_owned()],
            rows: self.rows(&request.sql),
            next_page: None,
        };
        pages.insert(query_id.clone(), page);
        Ok(query_id)
    }

    async fn status(&self, query_id: &Id) -> Result<QueryStatus> {
        if query_id.ends_with(['1', '4', '7']) {
            return Err(InterfaceError::new(ErrorKind::Retryable, "it is lost"));
        }
        Ok(QueryStatus::Succeeded {
            cost_microusd: Microusd(0),
        })
    }

    async fn results(&self, query_id: &Id, _: Option<&str>) -> Result<QueryPage> {
        let pages = self.pages.lock().unwrap();
        let page = pages.get(query_id).cloned();
        page.ok_or_else(|| InterfaceError::new(ErrorKind::NotFound, query_id.as_str()))
    }

    async fn cancel(&self, _: &Id) -> Result<()> {
        Ok(())
    }
}

/// What is asked about an investigation, or none if the question is about something else.
pub fn investigation_step(question: &Question, at_unix_ms: i64) -> Option<InvestigationStep> {
    question.output_schema["properties"].get("next")?;
    let shown: Vec<UntrustedContent> = serde_json::from_str(&question.data).unwrap();
    let case: Value = serde_json::from_str(&shown[0].content).unwrap();
    Some(InvestigationStep {
        case_id: case["case_id"].as_str().unwrap().to_owned(),
        at_unix_ms,
        cost_microusd: COST_OF_A_STEP,
    })
}

/// Does everything that a real model could do, also what it should not. The same question has the same answer.
pub fn next_step(question: &Question) -> Value {
    let choice = sha256(question.data.as_bytes()).as_bytes()[0] % 8;
    let can = |action: &str| {
        let schema = serde_json::to_string(&question.output_schema).unwrap();
        schema.contains(&format!("[\"{action}\"]"))
    };
    let next = match choice {
        0 | 1 if can("query") => json!({ "action": "query", "purpose": "look", "sql": "SELECT 1" }),
        2 if can("go_deeper") => json!({ "action": "go_deeper", "reason": "it is hard" }),
        3 => json!({ "action": "something else" }),
        4 => report(Some(99)),
        5 => report(None),
        _ => report(Some(0)),
    };
    json!({ "next": next })
}

/// Names a root cause only with a result, which may not exist.
fn report(result: Option<u32>) -> Value {
    let cause = result.map(|number| json!({ "claim": "a cause", "results": [number] }));
    json!({
        "action": "report", "root_cause": cause, "evidence": [], "confidence": "low",
        "next_step": "look at it",
    })
}

/// How many cases have changed since an investigation looked at them.
pub async fn waiting_investigations(world: &World) -> usize {
    waiting_case_ids(&*world.kv).await.unwrap().len()
}

pub async fn check_investigations(world: &World) {
    check_steps(&world.journal.investigations.steps());
    let history = world
        .tables
        .rows(TablePart::first_of(TableName::CaseHistory));
    let of_change =
        |change: &'static str| history.iter().filter(move |row| row["change"] == change);
    let requested = world.journal.investigations.requested_cases();
    let reports = saved_reports(world).await;
    // A case that was merged into another one needs no report of its own.
    let opened = of_change("opened").map(|row| row["case_id"].as_str().unwrap());
    let mut remaining = BTreeSet::new();
    for case_id in opened.chain(requested.iter().map(String::as_str)) {
        let case_id = case_id.parse().unwrap();
        remaining.insert(ScoreReader(&*world.kv).root(&case_id).await.unwrap());
    }
    let mut needed = 0;
    for case_id in &remaining {
        assert!(
            requested.contains(case_id.as_str()),
            "nobody asked about {case_id:?}"
        );
        if !needs_report(world, case_id).await {
            continue;
        }
        needed += 1;
        let newest = newest_report(&*world.kv, &*world.blobs, case_id).await;
        assert!(newest.unwrap().is_some(), "{case_id:?} has no report");
        let is_filed = of_change("report_received").any(|row| row["case_id"] == case_id.as_str());
        assert!(is_filed, "the history of {case_id:?} has no report");
    }
    for report in &reports {
        assert!(requested.contains(report.case_id.as_str()));
        check_evidence(world, report).await;
    }
    let alerts = world.journal.alerts.of(AlertKind::ReportReady);
    assert!(alerts.len() >= needed, "nobody heard of a report");
    assert!(alerts.len() <= reports.len(), "an alert is about no report");
}

/// The clock stands still while an investigation runs, so steps at one time belong together.
fn check_steps(steps: &[InvestigationStep]) {
    let mut of_case: BTreeMap<&str, Vec<&InvestigationStep>> = BTreeMap::new();
    for step in steps {
        of_case.entry(&step.case_id).or_default().push(step);
    }
    for (case_id, steps) in of_case {
        let paid: u64 = steps.iter().map(|step| step.cost_microusd).sum();
        assert!(paid <= *CASE_LIMIT, "{case_id} cost {paid}");
        for pair in steps.windows(2) {
            let pause = pair[1].at_unix_ms - pair[0].at_unix_ms;
            let is_far_enough = pause == 0 || pause >= HOUR_MS;
            assert!(is_far_enough, "{case_id} was investigated too often");
        }
    }
}

async fn saved_reports(world: &World) -> Vec<Report> {
    let page = world
        .blobs
        .list("reports/", None, usize::MAX)
        .await
        .unwrap();
    let mut reports = Vec::new();
    for path in page
        .paths
        .iter()
        .filter(|path| path.ends_with("/report.json"))
    {
        let report = world.blobs.get(path).await.unwrap();
        reports.push(serde_json::from_slice(&report).unwrap());
    }
    reports
}

/// Every claim can be followed to a result that is really there.
async fn check_evidence(world: &World, report: &Report) {
    let claims = report.root_cause.iter().chain(&report.evidence);
    for evidence in claims.flat_map(|claim| claim.queries.iter()) {
        let result = world.blobs.get(&evidence.result_path).await.unwrap();
        let result: QueryResult = serde_json::from_slice(&result).unwrap();
        assert_eq!(*result.sql, *evidence.query);
    }
}
