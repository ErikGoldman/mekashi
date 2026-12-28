use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use async_trait::async_trait;

use super::Faults;
use crate::interfaces::{Budget, QueryEngine};
use crate::{
    Authorization, ErrorKind, Id, InterfaceError, NonEmptyText, QueryEstimate, QueryPage,
    QueryRequest, QueryStart, QueryStatus, Result,
};

/// Returns planned results for exact SQL text, after asking the budget. SQL without a planned
/// result fails like a query with an error in it.
pub struct FakeQueryEngine {
    pub faults: Faults,
    budget: Arc<dyn Budget>,
    planned: Mutex<HashMap<String, PlannedQuery>>,
    runs: Mutex<HashMap<Id, QueryRun>>,
}

#[derive(Clone)]
struct PlannedQuery {
    estimate: QueryEstimate,
    pages: Vec<QueryPage>,
    keeps_running: bool,
}

struct QueryRun {
    status: QueryStatus,
    pages: Vec<QueryPage>,
}

impl FakeQueryEngine {
    pub fn new(budget: Arc<dyn Budget>) -> Self {
        Self {
            faults: Faults::default(),
            budget,
            planned: Mutex::default(),
            runs: Mutex::default(),
        }
    }

    /// `rows_per_page` splits the rows so that tests cover paging.
    pub fn plan_result(
        &self,
        sql: &str,
        columns: Vec<String>,
        rows: &[Vec<serde_json::Value>],
        rows_per_page: usize,
        estimate: QueryEstimate,
    ) {
        self.plan(
            sql,
            PlannedQuery {
                estimate,
                pages: split_into_pages(&columns, rows, rows_per_page),
                keeps_running: false,
            },
        );
    }

    /// Plans a query that runs until it is cancelled.
    pub fn plan_endless(&self, sql: &str, estimate: QueryEstimate) {
        self.plan(
            sql,
            PlannedQuery {
                estimate,
                pages: Vec::new(),
                keeps_running: true,
            },
        );
    }

    fn plan(&self, sql: &str, planned: PlannedQuery) {
        self.planned.lock().unwrap().insert(sql.to_owned(), planned);
    }

    fn find_plan(&self, request: &QueryRequest) -> Result<PlannedQuery> {
        self.planned
            .lock()
            .unwrap()
            .get(request.sql.as_str())
            .cloned()
            .ok_or_else(|| {
                InterfaceError::new(
                    ErrorKind::Permanent,
                    format!("no result planned for: {}", *request.sql),
                )
            })
    }

    fn start(&self, planned: PlannedQuery) -> Id {
        let status = if planned.keeps_running {
            QueryStatus::Running
        } else {
            QueryStatus::Succeeded {
                cost_microusd: planned.estimate.cost_microusd,
            }
        };
        let mut runs = self.runs.lock().unwrap();
        let query_id = Id::try_from(format!("query-{}", runs.len() + 1)).expect("a valid ID");
        runs.insert(
            query_id.clone(),
            QueryRun {
                status,
                pages: planned.pages,
            },
        );
        query_id
    }

    async fn run_within_budget(&self, request: &QueryRequest) -> Result<QueryStart> {
        let planned = self.find_plan(request)?;
        let authorization = self
            .budget
            .authorize(&request.context, request.max_cost_microusd)
            .await?;
        let (hold_id, degraded_tier) = match authorization {
            Authorization::Full { hold_id } => (hold_id, None),
            Authorization::Degraded { hold_id, tier } => (hold_id, Some(tier)),
            Authorization::Defer { until } => return Ok(QueryStart::Deferred { until }),
            Authorization::Deny { reason } => return Ok(QueryStart::Denied { reason }),
        };
        self.budget
            .settle(&hold_id, planned.estimate.cost_microusd)
            .await?;
        Ok(QueryStart::Started {
            query_id: self.start(planned),
            degraded_tier,
        })
    }

    fn with_run<T>(
        &self,
        query_id: &Id,
        use_run: impl FnOnce(&mut QueryRun) -> Result<T>,
    ) -> Result<T> {
        self.runs
            .lock()
            .unwrap()
            .get_mut(query_id)
            .ok_or_else(|| InterfaceError::new(ErrorKind::NotFound, query_id.as_str()))
            .and_then(use_run)
    }
}

/// Page tokens are page numbers. There is always a first page, even with no rows.
fn split_into_pages(
    columns: &[String],
    rows: &[Vec<serde_json::Value>],
    rows_per_page: usize,
) -> Vec<QueryPage> {
    let page_count = rows.len().div_ceil(rows_per_page).max(1);
    (0..page_count)
        .map(|index| QueryPage {
            columns: columns.to_vec(),
            rows: rows
                .iter()
                .skip(index * rows_per_page)
                .take(rows_per_page)
                .cloned()
                .collect(),
            next_page: (index + 1 < page_count)
                .then(|| NonEmptyText::try_from((index + 1).to_string()).expect("not empty")),
        })
        .collect()
}

fn page_of(run: &QueryRun, page: Option<&str>) -> Result<QueryPage> {
    match run.status {
        QueryStatus::Succeeded { .. } => page
            .unwrap_or("0")
            .parse::<usize>()
            .ok()
            .and_then(|index| run.pages.get(index).cloned())
            .ok_or_else(|| InterfaceError::new(ErrorKind::Permanent, "no such page")),
        QueryStatus::Running => Err(InterfaceError::new(
            ErrorKind::Retryable,
            "query is still running",
        )),
        QueryStatus::Failed { .. } | QueryStatus::Cancelled => Err(InterfaceError::new(
            ErrorKind::Permanent,
            "query has no results",
        )),
    }
}

#[async_trait]
impl QueryEngine for FakeQueryEngine {
    async fn estimate(&self, request: &QueryRequest) -> Result<QueryEstimate> {
        self.faults
            .around("query.estimate", async {
                Ok(self.find_plan(request)?.estimate)
            })
            .await
    }

    async fn run(&self, request: &QueryRequest) -> Result<QueryStart> {
        self.faults
            .around("query.run", self.run_within_budget(request))
            .await
    }

    async fn status(&self, query_id: &Id) -> Result<QueryStatus> {
        self.faults
            .around("query.status", async {
                self.with_run(query_id, |run| Ok(run.status.clone()))
            })
            .await
    }

    async fn results(&self, query_id: &Id, page: Option<&str>) -> Result<QueryPage> {
        self.faults
            .around("query.results", async {
                self.with_run(query_id, |run| page_of(run, page))
            })
            .await
    }

    async fn cancel(&self, query_id: &Id) -> Result<()> {
        self.faults
            .around("query.cancel", async {
                self.with_run(query_id, |run| {
                    if run.status == QueryStatus::Running {
                        run.status = QueryStatus::Cancelled;
                    }
                    Ok(())
                })
            })
            .await
    }
}
