use std::time::Duration;

use serde::Deserialize;
use siem_contracts::interfaces::QueryEngine;
use siem_contracts::{
    Id, Microusd, NonEmptyText, QueryPage, QueryRequest, QueryStatus, Result, SpendContext, Stage,
    TraceId,
};
use uuid::Uuid;

const EVENTS_FOUND: usize = 100;
const POLL_INTERVAL: Duration = Duration::from_millis(20);

#[derive(Deserialize)]
pub struct EventSearch {
    /// Empty for every source.
    source_id: String,
    /// In any field of the event. Upper and lower case are the same.
    text: String,
}

#[derive(Deserialize)]
pub struct TrendRequest {
    bucket: Bucket,
}

#[derive(Clone, Copy, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Bucket {
    Hour,
    Day,
    Month,
}

impl Bucket {
    fn as_sql(self) -> &'static str {
        match self {
            Self::Hour => "'hour'",
            Self::Day => "'day'",
            Self::Month => "'month'",
        }
    }
}

/// The newest events that match.
pub async fn find_events(engine: &dyn QueryEngine, search: &EventSearch) -> Result<QueryPage> {
    let source_id = quoted(&search.source_id);
    let text = quoted(&search.text);
    let sql = format!(
        "SELECT event_time, source_id, parser_id, entities, ocsf, unmapped FROM events_current
         WHERE ({source_id} = '' OR source_id = {source_id})
             AND (contains(lower(ocsf), lower({text})) OR contains(lower(unmapped), lower({text})))
         ORDER BY event_time DESC, event_id LIMIT {EVENTS_FOUND}"
    );
    run(engine, sql).await
}

/// How much arrived from each source, and how much of it no parser understood. Newest first, so that
/// the first page has the latest periods.
pub async fn trends(engine: &dyn QueryEngine, request: &TrendRequest) -> Result<QueryPage> {
    let bucket = request.bucket.as_sql();
    let sql = format!(
        "SELECT date_trunc({bucket}, window_start) AS time, source_id,
             coalesce(sum(records_out) FILTER (stage = 'ingest'), 0)::BIGINT AS received,
             coalesce(sum(failures) FILTER (stage = 'parse'), 0)::BIGINT AS not_parsed
         FROM stage_stats GROUP BY ALL ORDER BY time DESC, source_id"
    );
    run(engine, sql).await
}

fn quoted(text: &str) -> String {
    format!("'{}'", text.replace('\'', "''"))
}

/// Returns the first page.
async fn run(engine: &dyn QueryEngine, sql: String) -> Result<QueryPage> {
    let request = QueryRequest {
        context: SpendContext {
            request_id: Id::try_from(Uuid::new_v4().to_string()).expect("hex digits and hyphens"),
            trace_id: TraceId::try_from(Uuid::new_v4().simple().to_string()).expect("hex digits"),
            stage: Stage::Console,
            source_id: None,
        },
        sql: NonEmptyText::try_from(sql).expect("it is not empty"),
        max_cost_microusd: Microusd::from(0),
    };
    let query_id = engine.run(&request).await?;
    while engine.status(&query_id).await? == QueryStatus::Running {
        tokio::time::sleep(POLL_INTERVAL).await;
    }
    engine.results(&query_id, None).await
}
