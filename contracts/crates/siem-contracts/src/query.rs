use std::time::Duration;

use crate::interfaces::QueryEngine;
use crate::{Id, QueryRequest, QueryStatus, Result};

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
