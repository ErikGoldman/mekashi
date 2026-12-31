use std::collections::HashMap;
use std::sync::Arc;

use async_trait::async_trait;
use futures::future::try_join_all;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use siem_contracts::interfaces::QueryEngine;
use siem_contracts::query::{quoted, read_event, run_to_end};
use siem_contracts::{
    Entity, ErrorKind, Event, ExpectedSender, Id, InterfaceError, Microusd, NonEmptyText,
    QueryRequest, Result, SourceId, SpendContext, Stage, TimeWindow, Timestamp, TraceId,
};
use uuid::Uuid;

use crate::Suspect;
use crate::event_filter::EventFilter;
use crate::findings::earlier;
use crate::signals::SLOW_ATTACK_RULE;

/// As many as the query engine allows in one result, because each query takes a while to start.
const EVENTS_PER_QUERY: usize = 10_000;
/// Of a busy source, so many have about as many events as one result can hold.
const RAW_OBJECTS_PER_QUERY: usize = 3;
const SUSPECTS_PER_QUERY: usize = 5_000;
const SOURCES_PER_QUERY: usize = 5_000;
/// Each can have an entry for every hour of three days.
const SENDERS_PER_QUERY: usize = 2_000;
const DAY_MS: u64 = 24 * 60 * 60 * 1000;
const END_OF_TIME: &str = "9999-12-31T23:59:59.999Z";
/// The raw objects of the question that have a copy of the event.
const HOLDERS: &str = "holders";

/// A raw object whose events are in the table.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StoredObject {
    pub raw_object_id: Id,
    /// Of its events. No other files of the table are read.
    pub event_times: TimeWindow,
}

/// The events that are in the table now. Each is there once, as the newest parser made it.
#[async_trait]
pub trait StoredEvents: Send + Sync {
    /// By raw object. An event that several of them have is there for each.
    async fn of_raw_objects(
        &self,
        raw_objects: &[StoredObject],
        trace_id: &TraceId,
    ) -> Result<HashMap<Id, Vec<Event>>>;

    /// There can be more events than the filter lets through, but none of those is missing.
    async fn in_window(
        &self,
        source_id: &SourceId,
        window: &TimeWindow,
        filter: &EventFilter,
        trace_id: &TraceId,
    ) -> Result<Vec<Event>>;

    /// The time of the newest event that is not older than `since`.
    async fn newest_since(
        &self,
        source_id: &SourceId,
        since: &Timestamp,
        trace_id: &TraceId,
    ) -> Result<Option<Timestamp>>;
}

#[async_trait]
pub trait Arrivals: Send + Sync {
    /// When the last log of each sender arrived, in the same order. None if none is known. It does not
    /// use the time in the log, because the clock of a machine can be wrong.
    async fn last_arrivals(
        &self,
        senders: &[ExpectedSender],
        trace_id: &TraceId,
    ) -> Result<Vec<Option<Timestamp>>>;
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

/// How old the newest log of an hour was when it arrived.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
pub struct HourGap {
    pub hour_unix_ms: u64,
    /// 0 if the clock of the machine is ahead.
    pub gap_ms: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SenderGaps {
    pub source_id: SourceId,
    /// None for all logs of the source together, also those that name no machine.
    pub machine: Option<NonEmptyText>,
    /// The hours in which something arrived, the oldest first.
    pub hours: Vec<HourGap>,
}

#[async_trait]
pub trait ArrivalGaps: Send + Sync {
    /// Of every machine and every source with logs that arrived `since` then. No such log is about a time before
    /// `oldest_event`.
    async fn gaps(
        &self,
        since: &Timestamp,
        oldest_event: &Timestamp,
        trace_id: &TraceId,
    ) -> Result<Vec<SenderGaps>>;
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
    /// Side by side, because one query after the other cannot follow a busy source.
    async fn of_raw_objects(
        &self,
        raw_objects: &[StoredObject],
        trace_id: &TraceId,
    ) -> Result<HashMap<Id, Vec<Event>>> {
        let some = raw_objects.chunks(RAW_OBJECTS_PER_QUERY);
        let reads = some.map(|some| self.of_some_raw_objects(some, trace_id));
        let events = try_join_all(reads).await?;
        Ok(events.into_iter().flatten().collect())
    }

    async fn in_window(
        &self,
        source_id: &SourceId,
        window: &TimeWindow,
        filter: &EventFilter,
        trace_id: &TraceId,
    ) -> Result<Vec<Event>> {
        let condition = format!("source_id = {} AND {}", quoted(source_id), filter.as_sql());
        // An older copy can have what the filter wants although the current one does not.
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

    async fn newest_since(
        &self,
        source_id: &SourceId,
        since: &Timestamp,
        trace_id: &TraceId,
    ) -> Result<Option<Timestamp>> {
        let sql = format!(
            "SELECT max(event_time) FROM stored_events
             WHERE source_id = {} AND event_time >= {}::TIMESTAMPTZ",
            quoted(source_id),
            quoted(since)
        );
        let window = TimeWindow {
            start: since.clone(),
            end: END_OF_TIME.parse().expect("it is a time"),
        };
        let scope = Scope {
            window: Some(&window),
            source_id: Some(source_id),
            trace_id,
        };
        let (_, rows) = self.run(sql, scope).await?;
        let newest = rows.into_iter().flatten().next().unwrap_or_default();
        serde_json::from_value(newest).map_err(|error| {
            InterfaceError::new(ErrorKind::Permanent, format!("not a time: {error}"))
        })
    }
}

#[async_trait]
impl Arrivals for QueriedEvents {
    /// Ingest's count of a raw object says when the object's logs arrived.
    async fn last_arrivals(
        &self,
        senders: &[ExpectedSender],
        trace_id: &TraceId,
    ) -> Result<Vec<Option<Timestamp>>> {
        if senders.is_empty() {
            return Ok(Vec::new());
        }
        let wanted = senders.iter().enumerate().map(|(place, sender)| {
            let (type_, value) = sender.entity.as_ref().map_or(("", ""), |entity| {
                (entity.type_.as_str(), entity.value.as_str())
            });
            let source_id = quoted(&sender.source_id);
            format!(
                "({place}, {source_id}, {}, {})",
                quoted(type_),
                quoted(value)
            )
        });
        let wanted = wanted.collect::<Vec<_>>().join(", ");
        // It reads the events once, however many senders there are.
        let sql = format!(
            "WITH wanted(place, source_id, type, value) AS (VALUES {wanted}),
             files AS (
                 SELECT stat_id AS raw_object_id, source_id, max(window_end) AS arrival
                 FROM stage_stats WHERE stage = 'ingest' GROUP BY ALL
             ),
             named AS (
                 SELECT DISTINCT source_id, raw_object_id, entity.type AS type, entity.value AS value
                 FROM (SELECT source_id, raw_object_id, unnest(entities) AS entity FROM stored_events)
                 WHERE (source_id, entity.type, entity.value) IN
                     (SELECT (source_id, type, value) FROM wanted)
             ),
             heard AS (
                 SELECT source_id, '' AS type, '' AS value, arrival FROM files
                 UNION ALL
                 SELECT source_id, type, value, arrival
                 FROM named JOIN files USING (source_id, raw_object_id)
             )
             SELECT place, max(arrival) AS last_arrival
             FROM wanted LEFT JOIN heard USING (source_id, type, value)
             GROUP BY place ORDER BY place"
        );
        let (_, rows) = self.run(sql, Scope::everything(trace_id)).await?;
        let arrivals = rows.into_iter().map(|mut row| {
            let arrival = row.pop().unwrap_or_default();
            serde_json::from_value(arrival).map_err(|error| {
                InterfaceError::new(ErrorKind::Permanent, format!("not a time: {error}"))
            })
        });
        arrivals.collect()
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

#[async_trait]
impl ArrivalGaps for QueriedEvents {
    /// An event can have the time of arrival instead of the one that the log has. Then the log's own counts here.
    async fn gaps(
        &self,
        since: &Timestamp,
        oldest_event: &Timestamp,
        trace_id: &TraceId,
    ) -> Result<Vec<SenderGaps>> {
        let sql = |last: Option<&SenderGaps>| {
            let (source_id, machine) = last.map_or(("", ""), |last| {
                let machine = last.machine.as_ref().map_or("", |it| it.as_str());
                (last.source_id.as_str(), machine)
            });
            format!(
                "WITH arrived AS (
                     SELECT source_id, date_trunc('hour', received_at) AS hour, received_at,
                         lower(trim(coalesce(json_extract_string(ocsf, '$.device.hostname'), ''))) AS machine,
                         CASE WHEN event_time = received_at THEN coalesce(
                             TRY_CAST(json_extract_string(ocsf, '$.metadata.original_time') AS TIMESTAMPTZ), event_time
                         ) ELSE event_time END AS written_at
                     FROM stored_events
                     WHERE received_at >= {}::TIMESTAMPTZ
                 ),
                 hours AS (
                     SELECT source_id, coalesce(machine, '') AS machine, epoch_ms(hour) AS hour_unix_ms,
                         greatest(min(epoch_ms(received_at) - epoch_ms(written_at)), 0) AS gap_ms
                     FROM arrived
                     GROUP BY GROUPING SETS ((source_id, hour), (source_id, machine, hour))
                     HAVING machine IS NULL OR machine <> ''
                 )
                 SELECT source_id, machine,
                     list({{hour_unix_ms: hour_unix_ms, gap_ms: gap_ms}} ORDER BY hour_unix_ms) AS hours
                 FROM hours WHERE (source_id, machine) > ({}, {})
                 GROUP BY source_id, machine ORDER BY source_id, machine LIMIT {SENDERS_PER_QUERY}",
                quoted(since),
                quoted(source_id),
                quoted(machine),
            )
        };
        let read = |_: &[String], row| to_gaps(row);
        let window = TimeWindow {
            start: oldest_event.clone(),
            end: END_OF_TIME.parse().expect("it is a time"),
        };
        let scope = Scope {
            window: Some(&window),
            ..Scope::everything(trace_id)
        };
        self.all_rows(SENDERS_PER_QUERY, sql, read, scope).await
    }
}

impl QueriedEvents {
    /// The current copy of an event can be the one of another raw object.
    async fn of_some_raw_objects(
        &self,
        raw_objects: &[StoredObject],
        trace_id: &TraceId,
    ) -> Result<HashMap<Id, Vec<Event>>> {
        let named = raw_objects.iter().map(|it| quoted(&it.raw_object_id));
        let named: Vec<String> = named.collect();
        let condition = format!("raw_object_id IN ({})", named.join(", "));
        let sql = |last: Option<&(Vec<Id>, Event)>| {
            format!(
                "SELECT {HOLDERS}, current.* FROM current_events(
                     (SELECT list(event_id) FROM stored_events WHERE {condition})
                 ) AS current JOIN (
                     SELECT event_id, list(DISTINCT raw_object_id) AS {HOLDERS}
                     FROM stored_events WHERE {condition} GROUP BY event_id
                 ) USING (event_id)
                 WHERE event_id > {} ORDER BY event_id LIMIT {EVENTS_PER_QUERY}",
                quoted(last.map_or("", |(_, event)| &event.event_id))
            )
        };
        let mut by_raw_object = HashMap::<Id, Vec<Event>>::new();
        let window = TimeWindow::over(raw_objects.iter().map(|it| &it.event_times));
        let scope = Scope {
            window: window.as_ref(),
            ..Scope::everything(trace_id)
        };
        let events = self.all_rows(EVENTS_PER_QUERY, sql, to_held_event, scope);
        for (holders, event) in events.await? {
            for holder in holders {
                by_raw_object.entry(holder).or_default().push(event.clone());
            }
        }
        Ok(by_raw_object)
    }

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

fn to_gaps(row: Vec<Value>) -> Result<SenderGaps> {
    let row = serde_json::from_value(Value::Array(row));
    let (source_id, machine, hours): (SourceId, String, Vec<HourGap>) = row.map_err(|error| {
        InterfaceError::new(
            ErrorKind::Permanent,
            format!("not the gaps of a machine: {error}"),
        )
    })?;
    Ok(SenderGaps {
        source_id,
        machine: machine.parse().ok(),
        hours,
    })
}

/// With the raw objects in the column `HOLDERS`, which is the first.
fn to_held_event(columns: &[String], mut row: Vec<Value>) -> Result<(Vec<Id>, Event)> {
    let holders = serde_json::from_value(row.remove(0)).map_err(|error| {
        InterfaceError::new(ErrorKind::Permanent, format!("not raw objects: {error}"))
    })?;
    Ok((holders, read_event(&columns[1..], row)?))
}

#[cfg(feature = "testing")]
#[async_trait]
impl<T: StoredEvents> StoredEvents for siem_contracts::testing::Faulty<T> {
    async fn of_raw_objects(
        &self,
        raw_objects: &[StoredObject],
        trace_id: &TraceId,
    ) -> Result<HashMap<Id, Vec<Event>>> {
        let work = self.inner().of_raw_objects(raw_objects, trace_id);
        self.faults.around("events.of_raw_objects", work).await
    }

    async fn in_window(
        &self,
        source_id: &SourceId,
        window: &TimeWindow,
        filter: &EventFilter,
        trace_id: &TraceId,
    ) -> Result<Vec<Event>> {
        let work = self.inner().in_window(source_id, window, filter, trace_id);
        self.faults.around("events.in_window", work).await
    }

    async fn newest_since(
        &self,
        source_id: &SourceId,
        since: &Timestamp,
        trace_id: &TraceId,
    ) -> Result<Option<Timestamp>> {
        let work = self.inner().newest_since(source_id, since, trace_id);
        self.faults.around("events.newest_since", work).await
    }
}

#[cfg(feature = "testing")]
#[async_trait]
impl<T: Arrivals> Arrivals for siem_contracts::testing::Faulty<T> {
    async fn last_arrivals(
        &self,
        senders: &[ExpectedSender],
        trace_id: &TraceId,
    ) -> Result<Vec<Option<Timestamp>>> {
        let work = self.inner().last_arrivals(senders, trace_id);
        self.faults.around("events.last_arrivals", work).await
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

#[cfg(feature = "testing")]
#[async_trait]
impl<T: ArrivalGaps> ArrivalGaps for siem_contracts::testing::Faulty<T> {
    async fn gaps(
        &self,
        since: &Timestamp,
        oldest_event: &Timestamp,
        trace_id: &TraceId,
    ) -> Result<Vec<SenderGaps>> {
        let work = self.inner().gaps(since, oldest_event, trace_id);
        self.faults.around("events.gaps", work).await
    }
}
