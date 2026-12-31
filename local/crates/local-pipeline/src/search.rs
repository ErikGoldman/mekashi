use parsers::UNLIKELY_TIME;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use siem_contracts::indexed_values::{index_types, wanted_values};
use siem_contracts::interfaces::{Kv, QueryEngine};
use siem_contracts::query::{quoted, read_event, run_to_end};
use siem_contracts::{
    Entity, EntityType, Event, Id, InterfaceError, Microusd, NonEmptyText, QueryPage, QueryRequest,
    Result, Signal, SourceId, SpendContext, Stage, TimeWindow, Timestamp, TraceId,
};
use uuid::Uuid;

const EVENTS_FOUND: usize = 100;

#[derive(Deserialize)]
pub struct EventSearch {
    /// None for every source.
    source_id: Option<SourceId>,
    /// In any field of the event. Upper and lower case are the same. Empty for all.
    text: String,
    #[serde(flatten)]
    value: ValueSearch,
    window: TimeWindow,
    /// The last event that is known. Only older ones count then.
    after: Option<PlaceInResult>,
}

/// What people look for in the indexed fields.
#[derive(Deserialize)]
pub struct ValueSearch {
    /// Empty for events with any value.
    value: String,
    /// None for all types.
    value_type: Option<EntityType>,
}

#[derive(Deserialize)]
struct PlaceInResult {
    event_time: Timestamp,
    event_id: Id,
}

#[derive(Debug, thiserror::Error)]
pub enum SearchError {
    #[error(transparent)]
    Interface(#[from] InterfaceError),
    #[error("{0} cannot be a value of this type")]
    NotAValue(String),
}

impl ValueSearch {
    /// Empty if every event counts.
    async fn wanted(&self, kv: &dyn Kv) -> std::result::Result<Vec<Entity>, SearchError> {
        if self.value.trim().is_empty() {
            return Ok(Vec::new());
        }
        let types = index_types(kv).await?;
        let values = wanted_values(&types, self.value_type.as_ref(), &self.value);
        match values.is_empty() {
            true => Err(SearchError::NotAValue(self.value.clone())),
            false => Ok(values),
        }
    }
}

#[derive(Serialize)]
pub struct FoundEvents {
    columns: Vec<String>,
    rows: Vec<Vec<Value>>,
    /// Whether there can be older ones.
    has_more: bool,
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

const EVENT_COLUMNS: &str =
    "event_time, source_id, parser_id, indexed_values, ocsf, unmapped, event_id";

/// The newest events that match.
pub async fn find_events(
    engine: &dyn QueryEngine,
    kv: &dyn Kv,
    search: &EventSearch,
) -> std::result::Result<FoundEvents, SearchError> {
    let mut conditions = vec!["true".to_owned()];
    if let Some(source_id) = &search.source_id {
        conditions.push(format!("source_id = {}", quoted(source_id)));
    }
    if !search.text.is_empty() {
        let text = quoted(&search.text);
        conditions.push(format!(
            "(contains(lower(ocsf), lower({text})) OR contains(lower(unmapped), lower({text})))"
        ));
    }
    if let Some(last) = &search.after {
        let (time, id) = (quoted(&last.event_time), quoted(&last.event_id));
        conditions.push(format!(
            "(event_time < {time}::TIMESTAMPTZ OR (event_time = {time}::TIMESTAMPTZ AND event_id > {id}))"
        ));
    }
    let everything = request(format!(
        "SELECT {EVENT_COLUMNS} FROM events_current WHERE {}
         ORDER BY event_time DESC, event_id LIMIT {EVENTS_FOUND}",
        conditions.join(" AND ")
    ));
    let wanted = QueryRequest {
        having: search.value.wanted(kv).await?,
        window: Some(search.window.clone()),
        ..everything.clone()
    };
    let (found, read, all) = tokio::try_join!(
        first_page(engine, &wanted),
        engine.estimate(&wanted),
        engine.estimate(&everything)
    )?;
    Ok(FoundEvents {
        has_more: found.rows.len() == EVENTS_FOUND,
        columns: found.columns,
        rows: found.rows,
        read_bytes: read.scanned_bytes,
        all_bytes: all.scanned_bytes,
    })
}

/// On which days a value was in events: the day, the source, how many events, the first and the last time. The newest day
/// first. It reads every file that has the value.
pub async fn days_of_value(
    engine: &dyn QueryEngine,
    kv: &dyn Kv,
    search: &ValueSearch,
) -> std::result::Result<QueryPage, SearchError> {
    let sql = "SELECT date_trunc('day', event_time) AS day, source_id, count(*) AS events,
             min(event_time) AS first_seen, max(event_time) AS last_seen
         FROM events_current GROUP BY ALL ORDER BY day DESC, source_id LIMIT 1000";
    let request = QueryRequest {
        having: search.wanted(kv).await?,
        ..request(sql.to_owned())
    };
    Ok(first_page(engine, &request).await?)
}

/// To show people what the logs of a source look like.
pub async fn newest_events(engine: &dyn QueryEngine, source_id: &SourceId) -> Result<Vec<Event>> {
    let sql = format!(
        "SELECT * FROM events_current WHERE source_id = {} ORDER BY event_time DESC, event_id LIMIT {EVENTS_FOUND}",
        quoted(source_id)
    );
    let QueryPage { columns, rows, .. } = run(engine, sql).await?;
    rows.into_iter()
        .map(|row| read_event(&columns, row))
        .collect()
}

/// The logs that wait because their time cannot be right: source, machine, how many, and what is wrong with one of
/// them.
pub async fn unlikely_times(engine: &dyn QueryEngine) -> Result<QueryPage> {
    let sql = format!(
        "SELECT source_id, machine, count(*) AS logs, any_value(error) AS example FROM parse_failures
         WHERE starts_with(error, {})
         GROUP BY source_id, machine ORDER BY logs DESC, source_id, machine",
        quoted(UNLIKELY_TIME)
    );
    run(engine, sql).await
}

/// The events that a signal names, oldest first.
pub async fn events_of(engine: &dyn QueryEngine, signal: &Signal) -> Result<QueryPage> {
    let ids: Vec<String> = signal.event_ids.iter().map(|id| quoted(id)).collect();
    let sql = format!(
        "SELECT {EVENT_COLUMNS} FROM current_events([{}]::VARCHAR[])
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
        having: Vec::new(),
        window: None,
        max_cost_microusd: Microusd::from(0),
    }
}
