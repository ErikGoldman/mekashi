//! What people set about the events of a source, and what they see when its times are wrong.

use axum::http::StatusCode;
use detect::{ArrivalGaps, QueriedEvents, SenderGaps};
use serde_json::{Value, json};
use siem_contracts::interfaces::Clock;
use siem_contracts::{Event, Microusd, SourceScope, SystemClock, Timestamp, kv_keys};

use crate::Page;

const HOUR_MS: i64 = 60 * 60 * 1000;
const MINUTE_MS: i64 = 60 * 1000;

fn time(unix_ms: i64) -> Timestamp {
    Timestamp::from_unix_ms(unix_ms).unwrap()
}

fn now_ms() -> i64 {
    SystemClock.now().unix_ms().unwrap()
}

#[tokio::test]
async fn people_pick_fields_by_their_values_and_new_logs_are_indexed() {
    let page = Page::new().await;
    page.send(b"<13>1 2026-01-15T10:00:00Z Web-1 app - - - x".into())
        .await;
    page.finish().await;
    let found = page.get("/api/index-fields/found/syslog").await;
    let hostname = json!({ "field": "device.hostname", "examples": ["Web-1"] });
    assert!(found.as_array().unwrap().contains(&hostname), "{found}");

    let index_types = page.get("/api/ingestion").await["index_types"].clone();
    let mut with_app: Vec<Value> = index_types.as_array().unwrap().clone();
    with_app.push(json!({ "name": "app", "comparison": "exact" }));
    let own = json!({
        "schema_version": 1, "scope": { "kind": "source", "source_id": "syslog" },
        "index_fields": [{ "field": "device.hostname", "index_type": "app" }],
    });
    let (status, refused) = page.post("/api/index-fields", own.clone()).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{refused}");
    let types = json!({ "schema_version": 1, "index_types": with_app });
    assert_eq!(page.post("/api/index-types", types).await.0, 204);

    let request = json!({ "source_id": "syslog", "index_fields": own["index_fields"] });
    let (_, preview) = page.post("/api/index-fields/preview", request).await;
    let expected = json!({ "events": 1, "values": [{ "type": "app", "value": "Web-1" }] });
    assert_eq!(preview, expected);
    assert_eq!(page.post("/api/index-fields", own).await.0, 204);

    let without_types = json!({ "schema_version": 1, "index_types": [] });
    let (status, refused) = page.post("/api/index-types", without_types).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{refused}");
}

/// Nobody finds an event of last year who looks for what happens now. So such a log waits for a person.
#[tokio::test]
async fn logs_with_a_time_that_cannot_be_right_wait_until_a_person_decides() {
    let page = Page::new().await;
    let limit = |max_hours_late: u64, otherwise: &str| {
        json!({
            "schema_version": 1, "scope": { "kind": "source", "source_id": "syslog" },
            "max_hours_late": max_hours_late, "max_minutes_ahead": 10, "otherwise": otherwise,
            "current_within_minutes": 60,
        })
    };
    let set = async |setting: Value| page.post("/api/event-times", setting).await.0;
    assert_eq!(set(limit(168, "fail")).await, 204);
    for host in ["Old-1", "old-1", "old-2"] {
        let log = format!("<13>1 2020-01-15T10:00:00Z {host} app - - - from {host}");
        page.send(log.into()).await;
    }
    let now = time(now_ms());
    let current = format!("<13>1 {} new app - - - current", now.as_str());
    page.send(current.into()).await;
    page.finish().await;
    assert_eq!(page.find_events("syslog", "").await.len(), 1);
    let waiting = page.get("/api/event-times/unlikely").await;
    let counts: Vec<_> = waiting
        .as_array()
        .unwrap()
        .iter()
        .map(|row| (row[1].as_str().unwrap(), row[2].as_u64().unwrap()))
        .collect();
    assert_eq!(counts, [("old-1", 2), ("old-2", 1)], "{waiting}");
    assert!(waiting[0][3].as_str().unwrap().contains("2020-01-15"));

    assert_eq!(set(limit(168, "use_arrival")).await, 204);
    // The first puts the old logs in the queue again.
    page.finish().await;
    page.finish().await;
    let events = page.find_events("syslog", "from").await;
    assert_eq!(events.len(), 3);
    for event in &events {
        assert!(event[0].as_str().unwrap() >= now.as_str().split('T').next().unwrap());
        assert!(event[4].as_str().unwrap().contains("2020-01-15"));
    }
    assert_eq!(page.get("/api/event-times/unlikely").await, json!([]));

    let reset = page.post("/api/event-times/reset", json!("syslog")).await;
    assert_eq!(reset.0, 204);
    let settings = page.get("/api/ingestion").await;
    assert_eq!(settings["event_times"].as_array().unwrap().len(), 1);
}

struct Arrival {
    machine: &'static str,
    hours_ago: i64,
    gap_minutes: i64,
}

async fn store(page: &Page, arrivals: &[Arrival]) {
    let golden = include_str!("../../../../../contracts/fixtures/golden/syslog/events.json");
    let template = serde_json::from_str::<Vec<Event>>(golden)
        .unwrap()
        .remove(0);
    // Not at the edge of an hour, where the next line could be in another one.
    let now = now_ms() / HOUR_MS * HOUR_MS;
    let to_event = |(number, arrival): (usize, &Arrival)| {
        let mut event = template.clone();
        event.event_id = format!("{number:064x}").parse().unwrap();
        let received = now - arrival.hours_ago * HOUR_MS + number as i64;
        event.received_at = time(received);
        event.event_time = time(received - arrival.gap_minutes * MINUTE_MS);
        let device = json!({ "hostname": arrival.machine });
        event.ocsf.extra.insert("device".to_owned(), device);
        event
    };
    let events: Vec<_> = arrivals.iter().enumerate().map(to_event).collect();
    page.store_events("arrivals", &events).await;
}

fn arrivals_of(machine: &'static str, gaps: [i64; 3]) -> [Arrival; 3] {
    let mut hours_ago = 3;
    gaps.map(|gap_minutes| {
        hours_ago -= 1;
        Arrival {
            machine,
            hours_ago,
            gap_minutes,
        }
    })
}

#[tokio::test]
async fn the_gap_of_the_newest_log_of_each_hour_is_found() {
    let page = Page::new().await;
    let mut arrivals = Vec::from(arrivals_of("Late", [120, 121, 122]));
    // Only the newest log of an hour counts, and a clock that is ahead is not late.
    arrivals.extend(arrivals_of(" late", [900, 900, 900]));
    arrivals.extend(arrivals_of("current", [500, 1, -5]));
    arrivals.extend(arrivals_of("", [300, 0, 300]));
    arrivals.push(Arrival {
        machine: "long-ago",
        hours_ago: 100,
        gap_minutes: 0,
    });
    store(&page, &arrivals).await;
    let stored = QueriedEvents {
        engine: page.pipeline.query_engine.clone(),
        max_cost: Microusd::from(0),
    };
    let trace_id = "0".repeat(32).parse().unwrap();
    let days_ago = |days: i64| time(now_ms() - days * 24 * HOUR_MS);
    let found = stored
        .gaps(&days_ago(3), &days_ago(10), &trace_id)
        .await
        .unwrap();
    let minutes = |sender: &SenderGaps| -> Vec<i64> {
        let gaps = sender.hours.iter();
        gaps.map(|hour| hour.gap_ms as i64 / MINUTE_MS).collect()
    };
    let found: Vec<_> = found
        .iter()
        .map(|it| (it.machine.as_ref().map(|name| name.as_str()), minutes(it)))
        .collect();
    assert_eq!(
        found,
        [
            (None, vec![120, 0, 0]),
            (Some("current"), vec![500, 1, 0]),
            (Some("late"), vec![120, 121, 122]),
        ]
    );
}

#[tokio::test]
async fn a_machine_that_is_never_up_to_date_is_on_the_page() {
    let page = Page::new().await;
    let mut arrivals = Vec::from(arrivals_of("web-1", [120, 120, 120]));
    arrivals.extend(arrivals_of("web-2", [0, 0, 0]));
    store(&page, &arrivals).await;
    let (status, report) = page.post("/api/late-senders/check", json!({})).await;
    assert_eq!((status, &report["told"]), (StatusCode::OK, &json!(1)));
    let late = page.get("/api/ingestion").await["late_senders"].clone();
    assert_eq!(late.as_array().unwrap().len(), 1);
    assert_eq!(late[0]["sender"]["machine"], "web-1");
    let cause = late[0]["likely_cause"].as_str().unwrap();
    assert!(cause.contains("time zone"), "{cause}");
    let alerts = page.get("/api/overview").await["alerts"].to_string();
    assert!(alerts.contains("Logs of syslog always come late") && !alerts.contains("web-1"));
}

/// Then the time of arrival would say that every log is current.
#[tokio::test]
async fn the_time_in_the_log_counts_even_if_people_use_the_time_of_arrival() {
    let page = Page::new().await;
    let mut times = siem_contracts::settings::default_event_times();
    times.scope = SourceScope::Source("syslog".parse().unwrap());
    times.max_hours_late = 1.try_into().unwrap();
    times.otherwise = siem_contracts::UnlikelyTime::UseArrival;
    let key = kv_keys::event_times(&times.scope);
    siem_contracts::settings::save_record(&*page.pipeline.kv, &key, &times)
        .await
        .unwrap();
    page.pipeline
        .parser_promoter
        .apply_settings()
        .await
        .unwrap();
    let written = time(now_ms() - 5 * HOUR_MS);
    let log = format!("<13>1 {} slow app - - - x", written.as_str());
    page.send(log.into()).await;
    page.finish().await;
    let stored = QueriedEvents {
        engine: page.pipeline.query_engine.clone(),
        max_cost: Microusd::from(0),
    };
    let since = time(now_ms() - 24 * HOUR_MS);
    let trace_id = "0".repeat(32).parse().unwrap();
    let found = stored.gaps(&since, &since, &trace_id).await.unwrap();
    assert_eq!(found[1].machine.as_ref().unwrap().as_str(), "slow");
    assert!(found[1].hours[0].gap_ms as i64 >= 5 * HOUR_MS);
}
