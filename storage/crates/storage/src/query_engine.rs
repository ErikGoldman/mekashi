use std::collections::{BTreeMap, VecDeque};
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use futures::future::try_join_all;
use iceberg_tables::{Day, Days, PlannedFile, Schema};
use serde::Serialize;
use siem_contracts::decisions::{
    DecisionProgram, FileFacts, ProgramFailure, QueryRoute, RouteDecision, RouteFacts,
};
use siem_contracts::interfaces::QueryEngine;
use siem_contracts::table_parts::TablePart;
use siem_contracts::{
    Entity, ErrorKind, FinishedFile, Id, InterfaceError, InvalidTime, Microusd, NonEmptyText,
    QueryEstimate, QueryPage, QueryRequest, QueryStatus, Result, TableName, TimeWindow,
};
use tokio::task::AbortHandle;
use uuid::Uuid;

use crate::definitions::{self, definition};
use crate::iceberg::{CopiesOfEvent, path_for_duckdb, without_file_scheme};
use crate::worker::{QueriedTable, Worker};
use crate::{IcebergTables, SharedSearches, WorkerSettings, value_index};

const MAX_ROWS: usize = 10_000;
const ROWS_PER_PAGE: usize = 1_000;
/// Results of older queries are forgotten.
const KEEP_QUERIES: usize = 100;
/// Of all results together. A row can be a whole event, and a busy detector asks for many of them.
const KEEP_ROWS: usize = 5 * MAX_ROWS;

/// So many change at once in the list of outdated copies.
const EVENTS_PER_CHANGE: usize = 1_000;

/// Runs queries with DuckDB in the caller's own container, which costs nothing extra.
///
/// Every query has a process of its own, so queries run side by side, and the end of a
/// cancelled one is the end of its process.
pub struct DuckDbEngine {
    files: QueriedFiles,
    queries: Arc<Mutex<Queries>>,
}

/// Knows which files a query has to read.
#[derive(Clone)]
struct QueriedFiles {
    settings: WorkerSettings,
    tables: Arc<IcebergTables>,
    route: Route,
    shared: SharedSearches,
}

/// Which events a query sees.
#[derive(Clone, Debug, Default, Serialize)]
pub(crate) struct WantedEvents {
    /// With at least one of these values. Empty for all.
    having: Vec<Entity>,
    window: Option<TimeWindow>,
}

impl WantedEvents {
    fn of(request: &QueryRequest) -> Self {
        Self {
            having: request.having.clone(),
            window: request.window.clone(),
        }
    }

    fn days(&self) -> std::result::Result<Days, InvalidTime> {
        let Some(window) = &self.window else {
            return Ok(Days::All);
        };
        let first = Day::of_unix_ms(window.start.unix_ms()?);
        let last = Day::of_unix_ms(window.end.unix_ms()?.saturating_sub(1));
        Ok(Days::Within(first..=last))
    }
}

/// Decides which files a query reads.
type Route = Arc<dyn DecisionProgram<QueryRoute>>;

#[derive(Default)]
struct Queries {
    last_number: u64,
    by_number: BTreeMap<u64, Query>,
    /// The numbers of those that ended by themselves, in the order of their ends.
    finished: VecDeque<u64>,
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

impl Queries {
    fn finish(&mut self, number: u64, state: QueryState) {
        if let Some(query) = self.by_number.get_mut(&number)
            && matches!(query.state, QueryState::Running(_))
        {
            query.state = state;
            self.finished.push_back(number);
            self.forget_old_rows();
        }
    }

    /// Those that finished first, so that a slow query does not lose its result to quick ones that began later.
    fn forget_old_rows(&mut self) {
        while self.kept_rows() > KEEP_ROWS
            && let Some(oldest) = self.finished.pop_front()
        {
            self.by_number.remove(&oldest);
        }
    }

    fn kept_rows(&self) -> usize {
        let rows = self.by_number.values().map(|query| match &query.state {
            QueryState::Succeeded(result) => result.rows.len(),
            _ => 0,
        });
        rows.sum()
    }
}

impl DuckDbEngine {
    pub fn new(
        settings: WorkerSettings,
        tables: Arc<IcebergTables>,
        route: Route,
        shared: SharedSearches,
    ) -> Self {
        Self {
            files: QueriedFiles {
                settings,
                tables,
                route,
                shared,
            },
            queries: Arc::default(),
        }
    }

    /// Finds the copies of events that a query about some days has to leave out, and returns how many events changed.
    /// Something must call it again and again.
    ///
    /// It looks at all events, because the copies of one can be on any two days. `core/search_by_day` proves that a
    /// query of some days finds the same with this list as one of all days.
    pub async fn list_outdated_copies(&self) -> Result<u64> {
        let mut changed = 0;
        loop {
            let events = self.files.outdated_copies().await?;
            if events.is_empty() {
                return Ok(changed);
            }
            changed += events.len() as u64;
            self.files.tables.list_outdated_copies(&events).await?;
        }
    }

    fn start(&self, sql: String, wanted: WantedEvents) -> Id {
        let id = Id::try_from(Uuid::new_v4().to_string()).expect("hex digits and hyphens");
        let mut queries = self.queries.lock().unwrap();
        queries.last_number += 1;
        let number = queries.last_number;
        let files = self.files.clone();
        let finished = self.queries.clone();
        let task = tokio::spawn(async move {
            let state = match files.run(&sql, &wanted).await {
                Ok(result) => QueryState::Succeeded(result),
                Err(error) => QueryState::Failed(error),
            };
            finished.lock().unwrap().finish(number, state);
        });
        let query = Query {
            id: id.clone(),
            state: QueryState::Running(task.abort_handle()),
        };
        queries.by_number.insert(number, query);
        while queries.by_number.len() > KEEP_QUERIES
            && let Some((oldest, _)) = queries.by_number.pop_first()
        {
            queries.finished.retain(|finished| *finished != oldest);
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
        let files = self.files.find(&WantedEvents::of(request)).await?;
        let files = files.iter().flat_map(|(_, files)| files);
        Ok(QueryEstimate {
            // The most that the query can read.
            scanned_bytes: files.map(|file| file.bytes).sum(),
            cost_microusd: free(),
        })
    }

    async fn run(&self, request: &QueryRequest) -> Result<Id> {
        Ok(self.start(request.sql.to_string(), WantedEvents::of(request)))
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

#[derive(Debug, thiserror::Error)]
enum RouteError {
    #[error(transparent)]
    Interface(#[from] InterfaceError),
    #[error(transparent)]
    Program(#[from] ProgramFailure),
    #[error("the program decided about {reads} files and not {files}")]
    OtherFiles { reads: usize, files: usize },
}

impl QueriedFiles {
    async fn run(&self, sql: &str, wanted: &WantedEvents) -> Result<QueryPage> {
        let mut worker = Worker::new(self.settings.clone());
        let files = self.find(wanted).await?;
        let mut tables = queried_tables(&files);
        if !wanted.having.is_empty() {
            self.share_if_large(&files, &wanted.having, &mut tables)
                .await?;
        }
        worker.query(sql, MAX_ROWS, wanted, &tables).await
    }

    /// Lets the query read copies of the few events that it is about.
    async fn share_if_large(
        &self,
        files: &[(TableName, Vec<PlannedFile>)],
        having: &[Entity],
        tables: &mut [QueriedTable],
    ) -> Result<()> {
        let is_events = |table: TableName| table == TableName::Events;
        let events = files.iter().find(|(table, _)| is_events(*table));
        let queried = tables.iter_mut().find(|table| is_events(table.name));
        let (Some((_, events)), Some(queried)) = (events, queried) else {
            return Ok(());
        };
        let files = self.tables.table_files();
        let events = events.iter().map(|file| file.finished(files));
        let events: Vec<FinishedFile> = events.collect::<Result<_>>()?;
        if self.shared.is_worth_it(&events) {
            let search = self.shared.start(&events, having).await?;
            let copies = search.wait(files).await?;
            let copies = copies.iter().map(|path| files.address(path));
            queried.files = copies
                .map(|address| without_file_scheme(&address).to_owned())
                .collect();
        }
        Ok(())
    }

    /// Only of events for which the list is wrong, and not of all at once.
    async fn outdated_copies(&self) -> Result<Vec<CopiesOfEvent>> {
        let mut worker = Worker::new(self.settings.clone());
        let files = self.find(&WantedEvents::default()).await?;
        let tables = queried_tables(&files);
        worker.outdated_copies(EVENTS_PER_CHANGE, &tables).await
    }

    /// The files of every table that a query may read.
    async fn find(&self, wanted: &WantedEvents) -> Result<Vec<(TableName, Vec<PlannedFile>)>> {
        let days = wanted.days().map_err(|error| {
            InterfaceError::new(ErrorKind::Permanent, format!("the window: {error}"))
        })?;
        // The value index is for this program alone.
        let tables = definitions::ALL
            .into_iter()
            .filter(|table| *table != TableName::ValueIndex);
        let files = tables.map(async |table| {
            let days = match table {
                TableName::Events => &days,
                _ => &Days::All,
            };
            Ok((table, self.tables.files(table, days).await?))
        });
        let mut files = try_join_all(files).await?;
        let events = files
            .iter_mut()
            .find(|(table, _)| *table == TableName::Events);
        if let Some((_, files)) = events
            && !wanted.having.is_empty()
        {
            match self.which_to_read(&wanted.having, &days, files).await {
                Ok(reads) => {
                    let mut reads = reads.into_iter();
                    files.retain(|_| reads.next().expect("there is one for each file"));
                }
                Err(error) => {
                    tracing::error!(%error, "alarm: a query reads files that the index may know");
                }
            }
        }
        Ok(files)
    }

    /// The proved program V14 decides which files have none of the values.
    async fn which_to_read(
        &self,
        values: &[Entity],
        days: &Days,
        files: &[PlannedFile],
    ) -> std::result::Result<Vec<bool>, RouteError> {
        let index = self.tables.files(TableName::ValueIndex, days).await?;
        let known = value_index::look_up(self.tables.table_files(), &index, values).await?;
        let facts = files
            .iter()
            .map(|file| match known.get(path_for_duckdb(file)) {
                None => FileFacts::NotIndexed,
                Some(false) => FileFacts::HasNothing,
                Some(true) => FileFacts::HasSomething,
            });
        let facts = RouteFacts {
            files: facts.collect(),
        };
        let RouteDecision { reads } = self.route.ask(&facts).await?;
        if reads.len() != files.len() {
            return Err(RouteError::OtherFiles {
                reads: reads.len(),
                files: files.len(),
            });
        }
        Ok(reads)
    }
}

fn queried_tables(files: &[(TableName, Vec<PlannedFile>)]) -> Vec<QueriedTable> {
    let tables = files.iter();
    tables
        .map(|(table, files)| queried(*table, files))
        .collect()
}

fn queried(table: TableName, files: &[PlannedFile]) -> QueriedTable {
    let definition = definition(TablePart::first_of(table));
    let columns = Schema::new(&definition.columns).fields;
    let columns = columns
        .into_iter()
        .map(|field| (field.name, field.kind.sql()));
    QueriedTable {
        name: table,
        columns: columns.collect(),
        files: files
            .iter()
            .map(path_for_duckdb)
            .map(str::to_owned)
            .collect(),
    }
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

#[cfg(test)]
mod tests {
    use super::*;

    fn full_result() -> QueryState {
        QueryState::Succeeded(QueryPage {
            columns: Vec::new(),
            rows: vec![Vec::new(); MAX_ROWS],
            next_page: None,
        })
    }

    /// The rows of all kept results have to fit into the memory.
    #[tokio::test]
    async fn the_results_that_came_first_are_forgotten_when_there_are_too_many_rows() {
        let mut queries = Queries::default();
        for number in 0..=6 {
            let endless = tokio::spawn(std::future::pending::<()>());
            let query = Query {
                id: "q".parse().unwrap(),
                state: QueryState::Running(endless.abort_handle()),
            };
            queries.by_number.insert(number, query);
        }
        // The first one takes longest.
        for number in [1, 2, 3, 4, 5, 6, 0] {
            queries.finish(number, full_result());
        }
        let kept: Vec<u64> = queries.by_number.keys().copied().collect();
        assert_eq!(kept, [0, 3, 4, 5, 6]);
    }
}
