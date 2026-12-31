use std::time::Duration;

use serde_json::{Map, Value};

use crate::interfaces::QueryEngine;
use crate::{ErrorKind, Event, Id, InterfaceError, QueryRequest, QueryStatus, Result};

/// Columns that hold JSON as text.
const JSON_COLUMNS: [&str; 2] = ["ocsf", "unmapped"];
const POLL_INTERVAL: Duration = Duration::from_millis(20);

/// Runs a query and waits for its end. The results say whether it failed.
pub async fn run_to_end(engine: &dyn QueryEngine, request: &QueryRequest) -> Result<Id> {
    let query_id = engine.run(request).await?;
    wait_for_end(engine, &query_id).await?;
    Ok(query_id)
}

/// Returns how the query ended.
pub async fn wait_for_end(engine: &dyn QueryEngine, query_id: &Id) -> Result<QueryStatus> {
    loop {
        match engine.status(query_id).await? {
            QueryStatus::Running => tokio::time::sleep(POLL_INTERVAL).await,
            ended => return Ok(ended),
        }
    }
}

/// `text` as a value in SQL.
pub fn quoted(text: &str) -> String {
    format!("'{}'", text.replace('\'', "''"))
}

/// One row of `SELECT *` from a view of events.
pub fn read_event(columns: &[String], row: Vec<Value>) -> Result<Event> {
    let not_an_event = |error: serde_json::Error| {
        InterfaceError::new(ErrorKind::Permanent, format!("not an event: {error}"))
    };
    let mut fields: Map<String, Value> = columns.iter().cloned().zip(row).collect();
    for column in JSON_COLUMNS {
        if let Some(Value::String(text)) = fields.get(column) {
            let value = serde_json::from_str(text).map_err(not_an_event)?;
            fields.insert(column.to_owned(), value);
        }
    }
    serde_json::from_value(Value::Object(fields)).map_err(not_an_event)
}
