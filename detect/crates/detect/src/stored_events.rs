use std::sync::Arc;

use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use siem_contracts::interfaces::QueryEngine;
use siem_contracts::query::{quoted, read_event, run_to_end};
use siem_contracts::{
    Entity, ErrorKind, Event, Id, InterfaceError, Microusd, NonEmptyText, QueryRequest, Result,
    SourceId, SpendContext, Stage, TimeWindow, Timestamp, TraceId,
};
use uuid::Uuid;

use crate::Suspect;
use crate::findings::earlier;
use crate::signals::SLOW_ATTACK_RULE;

/// As many as the query engine allows in one result, because each query takes a while to start.
const EVENTS_PER_QUERY: usize = 10_000;
const SUSPECTS_PER_QUERY: usize = 5_000;
const SOURCES_PER_QUERY: usize = 5_000;
const DAY_MS: u64 = 24 * 60 * 60 * 1000;

/// The events that are in the table now. Each is there once, as the newest parser made it.
#[async_trait]
pub trait StoredEvents: Send + Sync {
    async fn in_window(
        &self,
        source_id: &SourceId,
        window: &TimeWindow,
        trace_id: &TraceId,
    ) -> Result<Vec<Event>>;
}

/// What an entity needs to be worth a look.
#[derive(Clone, Copy, Debug)]
pub struct EnoughSignals {
    pub signals: u64,
    /// So many different ones.
    pub rules: u64,
}

#[async_trait]
pub trait WeakSignals: Send + Sync {
    /// Every entity with enough signals of low severity in the window. Those that say that an attack is slow do
    /// not count.
    async fn suspects(
        &self,
        window: &TimeWindow,
        enough: EnoughSignals,
        trace_id: &TraceId,
    ) -> Result<Vec<Suspect>>;
}

/// How many logs a source sent.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SourceVolume {
    pub source_id: SourceId,
    pub logs: u64,
    /// At the same time of earlier days, the last day first. Days before the first known log are missing.
    pub usual: Vec<u64>,
}

#[async_trait]
pub trait Volumes: Send + Sync {
    /// Of every source that sent something lately. Logs count at the time when they arrived.
    async fn volumes(
        &self,
        window: &TimeWindow,
        earlier_days: u32,
        trace_id: &TraceId,
    ) -> Result<Vec<SourceVolume>>;

    /// What was spent for all sources together, and for how many logs.
    async fn spending(&self, window: &TimeWindow, trace_id: &TraceId) -> Result<LogSpending>;
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct LogSpending {
    pub cost_microusd: u64,
    pub logs: u64,
}

/// What a query is about.
#[derive(Clone, Copy)]
struct Scope<'a> {
    /// The query sees no other events. None for all.
    window: Option<&'a TimeWindow>,
    /// Who pays. None if it is about several.
    source_id: Option<&'a SourceId>,
    trace_id: &'a TraceId,
}

impl<'a> Scope<'a> {
    fn everything(trace_id: &'a TraceId) -> Self {
        Self {
            window: None,
            source_id: None,
            trace_id,
        }
    }
}

pub struct QueriedEvents {
    pub engine: Arc<dyn QueryEngine>,
    /// For each query.
    pub max_cost: Microusd,
}

#[async_trait]
impl StoredEvents for QueriedEvents {
    async fn in_window(
        &self,
        source_id: &SourceId,
        window: &TimeWindow,
        trace_id: &TraceId,
    ) -> Result<Vec<Event>> {
        let condition = format!("source_id = {}", quoted(source_id));
        let sql = |last: Option<&Event>| {
            format!(
                "SELECT * FROM current_events(
                     (SELECT list(event_id) FROM stored_events WHERE {condition})
                 ) WHERE {condition} AND event_id > {}
                 ORDER BY event_id LIMIT {EVENTS_PER_QUERY}",
                quoted(last.map_or("", |event| &event.event_id))
            )
        };
        let scope = Scope {
            window: Some(window),
            source_id: Some(source_id),
            trace_id,
        };
        self.all_rows(EVENTS_PER_QUERY, sql, read_event, scope)
            .await
    }
}

#[async_trait]
impl WeakSignals for QueriedEvents {
    /// The table has each signal once for each of its entities.
    async fn suspects(
        &self,
        window: &TimeWindow,
        enough: EnoughSignals,
        trace_id: &TraceId,
    ) -> Result<Vec<Suspect>> {
        let sql = |last: Option<&Suspect>| {
            let (last_type, last_value) = last.map_or(("", ""), |suspect| {
                (&suspect.entity.type_, &suspect.entity.value)
            });
            format!(
                "SELECT entity_type, entity_value, count(*) AS signals,
                     count(DISTINCT rule_id) AS rules, arg_max(source_id, event_time) AS source_id
                 FROM signal_entities
                 WHERE severity = 'low' AND rule_id <> {}
                     AND event_time >= {}::TIMESTAMPTZ AND event_time < {}::TIMESTAMPTZ
                     AND (entity_type, entity_value) > ({}, {})
                 GROUP BY entity_type, entity_value
                 HAVING signals >= {} AND rules >= {}
                 ORDER BY entity_type, entity_value LIMIT {SUSPECTS_PER_QUERY}",
                quoted(SLOW_ATTACK_RULE),
                quoted(&window.start),
                quoted(&window.end),
                quoted(last_type),
                quoted(last_value),
                enough.signals,
                enough.rules,
            )
        };
        let read = |_: &[String], row| to_suspect(row);
        self.all_rows(SUSPECTS_PER_QUERY, sql, read, Scope::everything(trace_id))
            .await
    }
}

#[async_trait]
impl Volumes for QueriedEvents {
    /// It looks back twice as far, to know whether a source existed on each of the days.
    async fn volumes(
        &self,
        window: &TimeWindow,
        earlier_days: u32,
        trace_id: &TraceId,
    ) -> Result<Vec<SourceVolume>> {
        let days_before = |time, days: u32| earlier(time, u64::from(days) * DAY_MS);
        let mut starts = Vec::new();
        let mut counts = Vec::new();
        for day in 0..=earlier_days {
            let start = days_before(&window.start, day)?;
            let end = days_before(&window.end, day)?;
            counts.push(format!(
                "coalesce(sum(records_out) FILTER (window_start >= {}::TIMESTAMPTZ
                     AND window_start < {}::TIMESTAMPTZ), 0)::BIGINT",
                quoted(&start),
                quoted(&end)
            ));
            starts.push(start);
        }
        let known_since = days_before(&window.start, 2 * earlier_days)?;
        let sql = |last: Option<&SourceVolume>| {
            format!(
                "SELECT source_id, min(window_start) AS first_arrival, [{}] AS logs
                 FROM stage_stats
                 WHERE stage = 'ingest' AND window_start >= {}::TIMESTAMPTZ AND source_id > {}
                 GROUP BY source_id ORDER BY source_id LIMIT {SOURCES_PER_QUERY}",
                counts.join(", "),
                quoted(&known_since),
                quoted(last.map_or("", |volume| &volume.source_id)),
            )
        };
        let read = |_: &[String], row| to_volume(row, &starts);
        self.all_rows(SOURCES_PER_QUERY, sql, read, Scope::everything(trace_id))
            .await
    }

    async fn spending(&self, window: &TimeWindow, trace_id: &TraceId) -> Result<LogSpending> {
        let (start, end) = (quoted(&window.start), quoted(&window.end));
        let sum = |column, table, time| {
            format!(
                "(SELECT coalesce(sum({column}), 0)::BIGINT FROM {table}
                  WHERE {time} >= {start}::TIMESTAMPTZ AND {time} < {end}::TIMESTAMPTZ)"
            )
        };
        let cost = sum("cost_microusd", "cost_log", "spent_at");
        let arrived = "(SELECT * FROM stage_stats WHERE stage = 'ingest')";
        let logs = sum("records_out", arrived, "window_start");
        let sql = format!("SELECT {cost}, {logs}");
        let (_, rows) = self.run(sql, Scope::everything(trace_id)).await?;
        let rows = rows.into_iter().map(Value::Array).collect();
        let sums = serde_json::from_value(Value::Array(rows));
        let [(cost_microusd, logs)]: [(u64, u64); 1] = sums.map_err(|error| {
            InterfaceError::new(ErrorKind::Permanent, format!("not two sums: {error}"))
        })?;
        Ok(LogSpending {
            cost_microusd,
            logs,
        })
    }
}

impl QueriedEvents {
    /// Asks again until a query gives fewer rows than its limit. `sql` gets the last row that is known, and must
    /// ask for those after it. `read` gets the names of the columns too.
    async fn all_rows<T>(
        &self,
        limit: usize,
        sql: impl Fn(Option<&T>) -> String,
        read: impl Fn(&[String], Vec<Value>) -> Result<T>,
        scope: Scope<'_>,
    ) -> Result<Vec<T>> {
        let mut all = Vec::new();
        loop {
            let (columns, rows) = self.run(sql(all.last()), scope).await?;
            let is_last = rows.len() < limit;
            for row in rows {
                all.push(read(&columns, row)?);
            }
            if is_last {
                return Ok(all);
            }
        }
    }

    /// Returns the names of the columns, and all rows.
    async fn run(&self, sql: String, scope: Scope<'_>) -> Result<(Vec<String>, Vec<Vec<Value>>)> {
        let request = QueryRequest {
            context: SpendContext {
                request_id: Id::try_from(Uuid::new_v4().to_string()).expect("hex and hyphens"),
                trace_id: scope.trace_id.clone(),
                stage: Stage::Detect,
                source_id: scope.source_id.cloned(),
            },
            sql: NonEmptyText::try_from(sql).expect("it is not empty"),
            having: Vec::new(),
            window: scope.window.cloned(),
            max_cost_microusd: self.max_cost,
        };
        let query_id = run_to_end(&*self.engine, &request).await?;
        let mut rows = Vec::new();
        let mut next_page: Option<NonEmptyText> = None;
        loop {
            let page = next_page.as_ref().map(|page| page.as_str());
            let page = self.engine.results(&query_id, page).await?;
            rows.extend(page.rows);
            next_page = page.next_page;
            if next_page.is_none() {
                return Ok((page.columns, rows));
            }
        }
    }
}

fn to_suspect(row: Vec<Value>) -> Result<Suspect> {
    let row = serde_json::from_value(Value::Array(row));
    let (type_, value, signals, rules, source_id) = row.map_err(|error| {
        InterfaceError::new(ErrorKind::Permanent, format!("not a suspect: {error}"))
    })?;
    Ok(Suspect {
        entity: Entity { type_, value },
        signals,
        rules,
        source_id,
    })
}

/// `starts` has the start of the window on the day itself and on each day before.
fn to_volume(row: Vec<Value>, starts: &[Timestamp]) -> Result<SourceVolume> {
    let row = serde_json::from_value(Value::Array(row));
    let (source_id, first_arrival, logs): (SourceId, Timestamp, Vec<u64>) =
        row.map_err(|error| {
            InterfaceError::new(ErrorKind::Permanent, format!("not a volume: {error}"))
        })?;
    let mut days = starts.iter().zip(&logs);
    let newest = days.next().map_or(0, |(_, logs)| *logs);
    let usual = days
        .take_while(|(start, _)| first_arrival <= **start)
        .map(|(_, logs)| *logs);
    Ok(SourceVolume {
        source_id,
        logs: newest,
        usual: usual.collect(),
    })
}

#[cfg(feature = "testing")]
#[async_trait]
impl<T: StoredEvents> StoredEvents for siem_contracts::testing::Faulty<T> {
    async fn in_window(
        &self,
        source_id: &SourceId,
        window: &TimeWindow,
        trace_id: &TraceId,
    ) -> Result<Vec<Event>> {
        let work = self.inner().in_window(source_id, window, trace_id);
        self.faults.around("events.in_window", work).await
    }
}

#[cfg(feature = "testing")]
#[async_trait]
impl<T: WeakSignals> WeakSignals for siem_contracts::testing::Faulty<T> {
    async fn suspects(
        &self,
        window: &TimeWindow,
        enough: EnoughSignals,
        trace_id: &TraceId,
    ) -> Result<Vec<Suspect>> {
        let work = self.inner().suspects(window, enough, trace_id);
        self.faults.around("signals.suspects", work).await
    }
}

#[cfg(feature = "testing")]
#[async_trait]
impl<T: Volumes> Volumes for siem_contracts::testing::Faulty<T> {
    async fn volumes(
        &self,
        window: &TimeWindow,
        earlier_days: u32,
        trace_id: &TraceId,
    ) -> Result<Vec<SourceVolume>> {
        let work = self.inner().volumes(window, earlier_days, trace_id);
        self.faults.around("stats.volumes", work).await
    }

    async fn spending(&self, window: &TimeWindow, trace_id: &TraceId) -> Result<LogSpending> {
        let work = self.inner().spending(window, trace_id);
        self.faults.around("costs.spending", work).await
    }
}
