//! What a detector asks the query engine, without the engine. `local/` runs the queries for real.

use std::sync::Mutex;

use async_trait::async_trait;
use detect::{EventFilter, QueriedEvents, StoredEvents};
use serde_json::{Value, json};
use siem_contracts::interfaces::QueryEngine;
use siem_contracts::{
    Id, Microusd, QueryEstimate, QueryPage, QueryRequest, QueryStatus, Result, TimeWindow, TraceId,
};

const ROWS_PER_PAGE: usize = 1_000;

/// Has so many events, and gives those after the last one that the query names.
struct ManyEvents {
    count: usize,
    asked: Mutex<Vec<String>>,
}

fn row(number: usize) -> Vec<Value> {
    let events: Vec<Value> = serde_json::from_str(include_str!(
        "../../../../../contracts/fixtures/golden/syslog/events.json"
    ))
    .unwrap();
    let mut event = events[0].clone();
    event["event_id"] = json!(format!("{number:064x}"));
    event["ocsf"] = json!(event["ocsf"].to_string());
    event["unmapped"] = json!(event["unmapped"].to_string());
    event.as_object().unwrap().values().cloned().collect()
}

fn columns() -> Vec<String> {
    let events: Vec<Value> = serde_json::from_str(include_str!(
        "../../../../../contracts/fixtures/golden/syslog/events.json"
    ))
    .unwrap();
    events[0].as_object().unwrap().keys().cloned().collect()
}

#[async_trait]
impl QueryEngine for ManyEvents {
    async fn estimate(&self, _: &QueryRequest) -> Result<QueryEstimate> {
        unreachable!()
    }

    async fn run(&self, request: &QueryRequest) -> Result<Id> {
        self.asked.lock().unwrap().push(request.sql.to_string());
        Ok("q".parse().unwrap())
    }

    async fn status(&self, _: &Id) -> Result<QueryStatus> {
        Ok(QueryStatus::Succeeded {
            cost_microusd: Microusd::from(0),
        })
    }

    async fn results(&self, _: &Id, page: Option<&str>) -> Result<QueryPage> {
        let sql = self.asked.lock().unwrap().last().unwrap().clone();
        let after = sql
            .split("event_id > '")
            .nth(1)
            .unwrap()
            .split('\'')
            .next()
            .unwrap();
        let first = usize::from_str_radix(after, 16).map_or(0, |last| last + 1);
        let limit: usize = sql.rsplit("LIMIT ").next().unwrap().parse().unwrap();
        let end = self.count.min(first + limit);
        let start = first + page.map_or(0, |page| page.parse().unwrap());
        let page_end = end.min(start + ROWS_PER_PAGE);
        Ok(QueryPage {
            columns: columns(),
            rows: (start..page_end).map(row).collect(),
            next_page: (page_end < end).then(|| (page_end - first).to_string().parse().unwrap()),
        })
    }

    async fn cancel(&self, _: &Id) -> Result<()> {
        unreachable!()
    }
}

#[tokio::test]
async fn every_event_is_read_once_however_many_there_are() {
    for count in [0, 1, 1_000, 10_000, 10_001] {
        let engine = std::sync::Arc::new(ManyEvents {
            count,
            asked: Mutex::default(),
        });
        let events = QueriedEvents {
            engine,
            max_cost: Microusd::from(0),
        };
        let trace_id = TraceId::try_from("0123456789abcdef0123456789abcdef").unwrap();
        let window = TimeWindow {
            start: "2026-01-15T10:00:00.000Z".parse().unwrap(),
            end: "2026-01-15T11:00:00.000Z".parse().unwrap(),
        };
        let found = events
            .in_window(
                &"syslog".parse().unwrap(),
                &window,
                &EventFilter::everything(),
                &trace_id,
            )
            .await
            .unwrap();
        let ids: std::collections::BTreeSet<_> = found
            .iter()
            .map(|event| event.event_id.to_string())
            .collect();
        assert_eq!((found.len(), ids.len()), (count, count));
    }
}
