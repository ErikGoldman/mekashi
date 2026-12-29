use serde::{Deserialize, Serialize};
use serde_json::Value;
use siem_contracts::interfaces::QueryEngine;
use siem_contracts::query::{quoted, run_to_end};
use siem_contracts::{
    Entity, EntityType, Id, Microusd, NonEmptyText, QueryPage, QueryRequest, Result, Signal,
    SpendContext, Stage, TraceId,
};
use uuid::Uuid;

const EVENTS_FOUND: usize = 100;

#[derive(Deserialize)]
pub struct EventSearch {
    /// Empty for every source.
    source_id: String,
    /// In any field of the event. Upper and lower case are the same.
    text: String,
    entity_type: EntityType,
    /// Empty for events about anything.
    entity_value: String,
}

impl EventSearch {
    fn about(&self) -> Option<Entity> {
        // The entities of events are in lower case too.
        let value = self.entity_value.trim().to_lowercase().parse().ok()?;
        Some(Entity {
            type_: self.entity_type.clone(),
            value,
        })
    }
}

#[derive(Serialize)]
pub struct FoundEvents {
    rows: Vec<Vec<Value>>,
    /// Of all tables.
    read_bytes: u64,
    /// What a query about everything reads.
    all_bytes: u64,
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

const EVENT_COLUMNS: &str = "event_time, source_id, parser_id, entities, ocsf, unmapped";

/// The newest events that match.
pub async fn find_events(engine: &dyn QueryEngine, search: &EventSearch) -> Result<FoundEvents> {
    let source_id = quoted(&search.source_id);
    let text = quoted(&search.text);
    let sql = format!(
        "SELECT {EVENT_COLUMNS} FROM events_current
         WHERE ({source_id} = '' OR source_id = {source_id})
             AND (contains(lower(ocsf), lower({text})) OR contains(lower(unmapped), lower({text})))
         ORDER BY event_time DESC, event_id LIMIT {EVENTS_FOUND}"
    );
    let everything = request(sql);
    let wanted = QueryRequest {
        about: search.about(),
        ..everything.clone()
    };
    let (found, read, all) = tokio::try_join!(
        first_page(engine, &wanted),
        engine.estimate(&wanted),
        engine.estimate(&everything)
    )?;
    Ok(FoundEvents {
        rows: found.rows,
        read_bytes: read.scanned_bytes,
        all_bytes: all.scanned_bytes,
    })
}

/// The events that a signal names, oldest first.
pub async fn events_of(engine: &dyn QueryEngine, signal: &Signal) -> Result<QueryPage> {
    let ids: Vec<String> = signal.event_ids.iter().map(|id| quoted(id)).collect();
    let sql = format!(
        "SELECT {EVENT_COLUMNS} FROM events_current WHERE event_id IN ({})
         ORDER BY event_time, event_id LIMIT {EVENTS_FOUND}",
        ids.join(", ")
    );
    run(engine, sql).await
}

/// How much arrived from each source, how much of it no parser understood, and how many signals its
/// events gave. Logs count when they arrive, and signals at the time of their events. Newest first, so
/// that the first page has the latest periods.
pub async fn trends(engine: &dyn QueryEngine, request: &TrendRequest) -> Result<QueryPage> {
    let bucket = request.bucket.as_sql();
    let sql = format!(
        "SELECT time, source_id, sum(received)::BIGINT AS received,
             sum(not_parsed)::BIGINT AS not_parsed, sum(signals)::BIGINT AS signals
         FROM (
             SELECT date_trunc({bucket}, window_start) AS time, source_id,
                 if(stage = 'ingest', records_out, 0) AS received,
                 if(stage = 'parse', failures, 0) AS not_parsed, 0 AS signals
             FROM stage_stats WHERE stage IN ('ingest', 'parse')
             UNION ALL
             SELECT date_trunc({bucket}, event_time), source_id, 0, 0, 1 FROM signals
         ) GROUP BY ALL ORDER BY time DESC, source_id"
    );
    run(engine, sql).await
}

async fn run(engine: &dyn QueryEngine, sql: String) -> Result<QueryPage> {
    first_page(engine, &request(sql)).await
}

async fn first_page(engine: &dyn QueryEngine, request: &QueryRequest) -> Result<QueryPage> {
    let query_id = run_to_end(engine, request).await?;
    engine.results(&query_id, None).await
}

fn request(sql: String) -> QueryRequest {
    QueryRequest {
        context: SpendContext {
            request_id: Id::try_from(Uuid::new_v4().to_string()).expect("hex digits and hyphens"),
            trace_id: TraceId::try_from(Uuid::new_v4().simple().to_string()).expect("hex digits"),
            stage: Stage::Console,
            source_id: None,
        },
        sql: NonEmptyText::try_from(sql).expect("it is not empty"),
        about: None,
        max_cost_microusd: Microusd::from(0),
    }
}
