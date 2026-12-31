use std::time::Duration;

use serde::{Deserialize, Serialize};
use serde_json::Value;
use siem_contracts::interfaces::QueryEngine;
use siem_contracts::query::wait_for_end;
use siem_contracts::{
    Entity, ErrorKind, Id, Microusd, NonEmptyText, QueryRequest, QueryStatus, Result, TimeWindow,
};

/// More would not fit into a question to a model anyway.
const MAX_ROWS: usize = 1_000;
/// An attacker chooses what is in the logs, so it must not make a question expensive.
const BYTES_SHOWN: usize = 20_000;

/// The result of a query, as people can look it up later.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct QueryResult {
    /// Why the model wanted it.
    pub purpose: String,
    pub sql: NonEmptyText,
    /// It saw only events with one of these values. Empty for all.
    pub having: Vec<Entity>,
    /// It saw only events of this time.
    pub window: Option<TimeWindow>,
    pub columns: Vec<String>,
    pub rows: Vec<Vec<Value>>,
    /// Whether these are all rows.
    pub is_complete: bool,
}

/// How a query ended, with what it cost.
pub(crate) struct Ended {
    pub cost: Microusd,
    /// The rows, or why there are none.
    pub result: std::result::Result<QueryResult, String>,
}

impl Ended {
    pub fn refused(reason: String) -> Self {
        Self {
            cost: Microusd(0),
            result: Err(reason),
        }
    }
}

/// If nobody knows what a query cost, the most that it was allowed to cost counts.
pub(crate) async fn run(
    engine: &dyn QueryEngine,
    request: &QueryRequest,
    purpose: &str,
    time_limit: Duration,
) -> Ended {
    let failed = |reason: String| Ended {
        cost: request.max_cost_microusd,
        result: Err(reason),
    };
    let query_id = match engine.run(request).await {
        Ok(query_id) => query_id,
        Err(error) if error.kind == ErrorKind::Permanent => {
            return Ended::refused(error.to_string());
        }
        Err(error) => return failed(error.to_string()),
    };
    match tokio::time::timeout(time_limit, wait_for_end(engine, &query_id)).await {
        Ok(Ok(QueryStatus::Succeeded { cost_microusd })) => Ended {
            cost: cost_microusd,
            result: read(engine, &query_id, request, purpose)
                .await
                .map_err(|error| error.to_string()),
        },
        Ok(Ok(QueryStatus::Failed { error })) => failed(error.to_string()),
        Ok(Ok(QueryStatus::Cancelled | QueryStatus::Running)) => {
            failed("the query was cancelled".to_owned())
        }
        Ok(Err(error)) => {
            cancel(engine, &query_id).await;
            failed(error.to_string())
        }
        Err(_) => {
            cancel(engine, &query_id).await;
            let seconds = time_limit.as_secs();
            failed(format!("the query took longer than {seconds} seconds"))
        }
    }
}

async fn cancel(engine: &dyn QueryEngine, query_id: &Id) {
    if let Err(error) = engine.cancel(query_id).await {
        tracing::warn!(%error, "a query may still be running");
    }
}

async fn read(
    engine: &dyn QueryEngine,
    query_id: &Id,
    request: &QueryRequest,
    purpose: &str,
) -> Result<QueryResult> {
    let mut found = engine.results(query_id, None).await?;
    let mut rows = found.rows;
    while let Some(page) = found.next_page.take() {
        if rows.len() >= MAX_ROWS {
            found.next_page = Some(page);
            break;
        }
        let next = engine.results(query_id, Some(&page)).await?;
        rows.extend(next.rows);
        found.next_page = next.next_page;
    }
    let is_complete = found.next_page.is_none() && rows.len() <= MAX_ROWS;
    rows.truncate(MAX_ROWS);
    Ok(QueryResult {
        purpose: purpose.to_owned(),
        sql: request.sql.clone(),
        having: request.having.clone(),
        window: request.window.clone(),
        columns: found.columns,
        rows,
        is_complete,
    })
}

impl QueryResult {
    /// For a model: one line for each row, as long as there is room.
    pub(crate) fn shown(&self) -> String {
        let columns = serde_json::to_string(&self.columns).expect("text is valid JSON");
        let mut lines = vec![format!("columns: {columns}")];
        let mut room = BYTES_SHOWN.saturating_sub(columns.len());
        let mut shown = 0;
        for row in &self.rows {
            let line = serde_json::to_string(row).expect("a row is valid JSON");
            if line.len() > room {
                break;
            }
            room -= line.len();
            shown += 1;
            lines.push(line);
        }
        let found = self.rows.len();
        lines.push(match (shown == found, self.is_complete) {
            (true, true) => format!("These are all {found} rows."),
            (_, true) => format!("These are {shown} of {found} rows. The others do not fit."),
            (_, false) => format!("These are {shown} rows. There are more than {found}."),
        });
        lines.join("\n")
    }
}
