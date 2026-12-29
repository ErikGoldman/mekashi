use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use siem_contracts::decisions::{
    DecisionProgram, ProgramFailure, QueryRoute, RouteDecision, RouteFacts,
};
use siem_contracts::interfaces::QueryEngine;
use siem_contracts::{
    Entity, ErrorKind, Id, InterfaceError, Microusd, NonEmptyText, QueryEstimate, QueryPage,
    QueryRequest, QueryStatus, Result,
};
use tokio::task::AbortHandle;
use uuid::Uuid;

use crate::worker::QueryScope;
use crate::{StorageWorker, WorkerSettings};

const MAX_ROWS: usize = 10_000;
const ROWS_PER_PAGE: usize = 1_000;
/// Results of older queries are forgotten.
const KEEP_QUERIES: usize = 100;

/// Runs queries with DuckDB in the caller's own container, which costs nothing extra.
///
/// Every query has a worker process of its own, so queries run side by side, and the end of a
/// cancelled one is the end of its process.
pub struct DuckDbEngine {
    settings: WorkerSettings,
    route: Route,
    queries: Arc<Mutex<Queries>>,
}

/// Decides which files a query reads.
type Route = Arc<dyn DecisionProgram<QueryRoute>>;

#[derive(Default)]
struct Queries {
    last_number: u64,
    by_number: BTreeMap<u64, Query>,
}

struct Query {
    id: Id,
    state: QueryState,
}

enum QueryState {
    Running(AbortHandle),
    Succeeded(QueryPage),
    Failed(InterfaceError),
    Cancelled,
}

impl DuckDbEngine {
    pub fn new(settings: WorkerSettings, route: Route) -> Self {
        Self {
            settings,
            route,
            queries: Arc::default(),
        }
    }

    fn start(&self, sql: String, about: Option<Entity>) -> Id {
        let id = Id::try_from(Uuid::new_v4().to_string()).expect("hex digits and hyphens");
        let mut queries = self.queries.lock().unwrap();
        queries.last_number += 1;
        let number = queries.last_number;
        let worker = StorageWorker::new(self.settings.clone());
        let route = self.route.clone();
        let finished = self.queries.clone();
        let task = tokio::spawn(async move {
            let scope = scope(&worker, &*route, about).await;
            let state = match worker.query(&sql, MAX_ROWS, &scope).await {
                Ok(result) => QueryState::Succeeded(result),
                Err(error) => QueryState::Failed(error),
            };
            let mut queries = finished.lock().unwrap();
            if let Some(query) = queries.by_number.get_mut(&number)
                && matches!(query.state, QueryState::Running(_))
            {
                query.state = state;
            }
        });
        let query = Query {
            id: id.clone(),
            state: QueryState::Running(task.abort_handle()),
        };
        queries.by_number.insert(number, query);
        while queries.by_number.len() > KEEP_QUERIES {
            queries.by_number.pop_first();
        }
        id
    }

    fn with_query<T>(&self, id: &Id, use_query: impl FnOnce(&mut Query) -> Result<T>) -> Result<T> {
        let mut queries = self.queries.lock().unwrap();
        let query = queries.by_number.values_mut().find(|query| query.id == *id);
        use_query(query.ok_or_else(|| InterfaceError::new(ErrorKind::NotFound, id.as_str()))?)
    }
}

impl Drop for Query {
    fn drop(&mut self) {
        if let QueryState::Running(task) = &self.state {
            task.abort();
        }
    }
}

#[async_trait]
impl QueryEngine for DuckDbEngine {
    async fn estimate(&self, request: &QueryRequest) -> Result<QueryEstimate> {
        let worker = StorageWorker::new(self.settings.clone());
        let scope = scope(&worker, &*self.route, request.about.clone()).await;
        Ok(QueryEstimate {
            scanned_bytes: worker.scanned_bytes(&scope).await?,
            cost_microusd: free(),
        })
    }

    async fn run(&self, request: &QueryRequest) -> Result<Id> {
        Ok(self.start(request.sql.to_string(), request.about.clone()))
    }

    async fn status(&self, query_id: &Id) -> Result<QueryStatus> {
        self.with_query(query_id, |query| {
            Ok(match &query.state {
                QueryState::Running(_) => QueryStatus::Running,
                QueryState::Succeeded(_) => QueryStatus::Succeeded {
                    cost_microusd: free(),
                },
                QueryState::Failed(error) => QueryStatus::Failed {
                    error: NonEmptyText::try_from(error.to_string()).expect("it has a kind"),
                },
                QueryState::Cancelled => QueryStatus::Cancelled,
            })
        })
    }

    async fn results(&self, query_id: &Id, page: Option<&str>) -> Result<QueryPage> {
        self.with_query(query_id, |query| match &query.state {
            QueryState::Running(_) => Err(InterfaceError::new(
                ErrorKind::Retryable,
                "the query is still running",
            )),
            QueryState::Succeeded(result) => page_of(result, page),
            QueryState::Failed(error) => {
                Err(InterfaceError::new(ErrorKind::Permanent, &error.message))
            }
            QueryState::Cancelled => Err(InterfaceError::new(
                ErrorKind::Permanent,
                "the query was cancelled",
            )),
        })
    }

    async fn cancel(&self, query_id: &Id) -> Result<()> {
        self.with_query(query_id, |query| {
            if let QueryState::Running(task) = &query.state {
                task.abort();
                query.state = QueryState::Cancelled;
            }
            Ok(())
        })
    }
}

/// The proved program V14 decides which files have nothing about the entity. Without an answer the query reads all.
async fn scope(
    worker: &StorageWorker,
    route: &dyn DecisionProgram<QueryRoute>,
    about: Option<Entity>,
) -> QueryScope {
    let skipped_files = match &about {
        None => Vec::new(),
        Some(entity) => files_without(worker, route, entity)
            .await
            .unwrap_or_else(|error| {
                tracing::error!(%error, "alarm: a query reads files that the index may know");
                Vec::new()
            }),
    };
    QueryScope {
        about,
        skipped_files,
    }
}

#[derive(Debug, thiserror::Error)]
enum RouteError {
    #[error(transparent)]
    Interface(#[from] InterfaceError),
    #[error(transparent)]
    Program(#[from] ProgramFailure),
    #[error("the program decided about {reads} files and not {files}")]
    OtherFiles { reads: usize, files: usize },
}

async fn files_without(
    worker: &StorageWorker,
    route: &dyn DecisionProgram<QueryRoute>,
    entity: &Entity,
) -> std::result::Result<Vec<String>, RouteError> {
    let files = worker.what_is_known(entity).await?;
    let facts = RouteFacts {
        files: files.iter().map(|file| file.facts).collect(),
    };
    let RouteDecision { reads } = route.ask(&facts).await?;
    if reads.len() != files.len() {
        return Err(RouteError::OtherFiles {
            reads: reads.len(),
            files: files.len(),
        });
    }
    let skipped = files.into_iter().zip(reads).filter(|(_, is_read)| !is_read);
    Ok(skipped.map(|(file, _)| file.path).collect())
}

fn free() -> Microusd {
    Microusd::from(0)
}

/// The name of a page is the number of its first row.
fn page_of(result: &QueryPage, page: Option<&str>) -> Result<QueryPage> {
    let start: usize = page
        .unwrap_or("0")
        .parse()
        .map_err(|_| InterfaceError::new(ErrorKind::Permanent, "no such page"))?;
    let end = start.saturating_add(ROWS_PER_PAGE);
    Ok(QueryPage {
        columns: result.columns.clone(),
        rows: result
            .rows
            .iter()
            .skip(start)
            .take(ROWS_PER_PAGE)
            .cloned()
            .collect(),
        next_page: (end < result.rows.len())
            .then(|| NonEmptyText::try_from(end.to_string()).expect("a number is not empty")),
    })
}
