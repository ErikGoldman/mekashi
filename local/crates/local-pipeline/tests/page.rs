use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use axum::Router;
use axum::body::{Body, to_bytes};
use axum::http::{Request, StatusCode};
use decision_programs::built_programs;
use detect::{Arrivals, EnoughSignals, QueriedEvents, Volumes, WeakSignals};
use local_adapters::SystemClock;
use local_pipeline::{
    LOCAL_CREDENTIAL, LocalPipeline, PipelineSettings, model_providers, parser_sandbox, router,
};
use serde_json::{Value, json};
use siem_contracts::identity::sha256;
use siem_contracts::interfaces::{Clock, Kv, QueryEngine, Queue};
use siem_contracts::query::run_to_end;
use siem_contracts::{
    BlobPath, ExpectedSender, Microusd, SignalEntity, StageStat, TimeWindow, Timestamp, kv_keys,
};
use tempfile::TempDir;
use tokio::net::TcpListener;
use tower::ServiceExt;

const SMALL: &str = "<13>1 2026-01-15T10:00:00Z host app - - - <b>small</b>";

struct Page {
    _folder: TempDir,
    pipeline: Arc<LocalPipeline>,
    router: Router,
}

impl Page {
    async fn new() -> Self {
        let folder = TempDir::new().unwrap();
        let settings = PipelineSettings {
            data: folder.path().to_owned(),
            batch_interval: Duration::ZERO,
            wait_for_more: Duration::ZERO,
            storage_worker: PathBuf::from(env!("CARGO_MANIFEST_DIR"))
                .join("../../../.venv/bin/storage-worker"),
            programs: built_programs(),
            parser_sandbox: parser_sandbox(env!("CARGO_BIN_EXE_local-pipeline").into()),
            model_providers: model_providers(),
        };
        let pipeline = Arc::new(LocalPipeline::open(settings).await.unwrap());
        let router = router(pipeline.clone());
        let page = Self {
            _folder: folder,
            pipeline,
            router,
        };
        page.receive_alerts().await;
        page
    }

    /// Alerts come in over the network, unlike everything that a test asks for.
    async fn receive_alerts(&self) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        self.pipeline.show_alerts_at(address).await.unwrap();
        let router = self.router.clone();
        tokio::spawn(async move { axum::serve(listener, router).await });
    }

    async fn call(&self, request: Request<Body>) -> (StatusCode, Value) {
        let response = self.router.clone().oneshot(request).await.unwrap();
        let status = response.status();
        let body = to_bytes(response.into_body(), usize::MAX).await.unwrap();
        (status, serde_json::from_slice(&body).unwrap_or_default())
    }

    async fn get(&self, path: &str) -> Value {
        let (status, answer) = self
            .call(Request::get(path).body(Body::empty()).unwrap())
            .await;
        assert_eq!(status, StatusCode::OK, "{path}: {answer}");
        answer
    }

    async fn find_events(&self, source_id: &str, text: &str) -> Vec<Value> {
        let query = format!("source_id={source_id}&text={text}&entity_type=ip&entity_value=");
        let found = self.get(&format!("/api/events?{query}")).await;
        found["rows"].as_array().unwrap().clone()
    }

    async fn post(&self, path: &str, body: Value) -> (StatusCode, Value) {
        let request = Request::post(path)
            .header("content-type", "application/json")
            .body(body.to_string().into())
            .unwrap();
        self.call(request).await
    }

    /// It reviews weak groups from then on.
    async fn assign_pretend_model(&self) -> (StatusCode, Value) {
        self.assign_pretend_model_to("group_review").await
    }

    async fn assign_pretend_model_to(&self, task: &str) -> (StatusCode, Value) {
        let assign = json!({ "task": task, "primary": "pretend-model", "fallback": null });
        self.post("/api/assignments", assign).await
    }

    async fn finish(&self) {
        while self.pipeline.step().await.unwrap() > 0 {}
    }

    async fn send(&self, body: Vec<u8>) {
        self.send_to("syslog", body).await;
    }

    async fn send_to(&self, source: &str, body: Vec<u8>) {
        let request = Request::post(format!("/v1/logs/{source}"))
            .header("authorization", format!("Bearer {LOCAL_CREDENTIAL}"))
            .body(body.into())
            .unwrap();
        assert_eq!(self.call(request).await.0, StatusCode::ACCEPTED);
    }
}

#[tokio::test]
async fn a_log_can_be_followed_from_the_request_to_its_events() {
    let page = Page::new().await;
    page.send(SMALL.into()).await;
    page.send(vec![b'x'; 300_000]).await;
    let before = page.get("/api/overview").await;
    assert_eq!(before["queues"]["accepted"]["waiting"], 2);
    assert_eq!(before["requests"][0]["is_large"], true);
    assert_eq!(before["requests"][1]["raw_file"], Value::Null);

    page.pipeline.step().await.unwrap();
    let written = page.get("/api/overview").await;
    assert_eq!(written["queues"]["accepted"]["succeeded"], 2);
    assert_eq!(written["queues"]["parse"]["waiting"], 1);
    assert_eq!(written["raw_files"][0]["event_count"], Value::Null);

    page.pipeline.step().await.unwrap();
    let after = page.get("/api/overview").await;
    assert_eq!(after["queues"]["parse"]["succeeded"], 1);
    assert_eq!(after["event_count"], 1);
    assert_eq!(after["raw_files"][0]["failure_count"], 1);
    assert_eq!(after["totals"][0]["records"], 2);
    assert_eq!(after["totals"][0]["parse_failures"], 1);

    let small = &after["requests"][1];
    let message_id = small["message_id"].as_str().unwrap();
    let request = page.get(&format!("/api/requests/{message_id}")).await;
    assert_eq!(request["body"]["text"], SMALL);
    let file = small["raw_file"].as_str().unwrap();
    let file = page.get(&format!("/api/raw-files/{file}")).await;
    assert_eq!(
        file["records"][0]["header"]["record_id"],
        small["record_id"]
    );
    assert_eq!(file["records"][0]["body"]["text"], SMALL);
    let event = &file["records"][0]["events"][0];
    assert_eq!(event["ocsf"]["message"], "<b>small</b>");
    assert_eq!(file["records"][1]["body"]["is_cut"], true);
    assert_eq!(file["records"][1]["event_count"], 0);
    assert!(file["records"][1]["failure"].is_string());
}

impl Page {
    /// As if it had been received long ago.
    async fn make_old(&self, raw_file: &str) {
        let path: BlobPath = raw_file.parse().unwrap();
        let key = kv_keys::raw_object_status(&"syslog".parse().unwrap(), &path);
        let record = self.pipeline.kv.get(&key).await.unwrap();
        let mut status: Value = serde_json::from_str(&record.value).unwrap();
        status["newest_received_at"] = json!("2020-01-01T00:00:00.000Z");
        let value = status.to_string();
        let kv = &self.pipeline.kv;
        let written = kv.compare_and_set(&key, &record.version, &value, None);
        written.await.unwrap();
    }
}

#[tokio::test]
async fn a_raw_file_is_deleted_only_once_all_of_it_is_stored() {
    let page = Page::new().await;
    page.send(SMALL.into()).await;
    page.pipeline.step().await.unwrap();
    let raw_file = async || page.get("/api/overview").await["raw_files"][0].clone();
    let path = raw_file().await["path"].as_str().unwrap().to_owned();
    page.make_old(&path).await;
    let one_day = json!({ "kind": "days", "days": 1 });
    let too_early = page.post("/api/raw-ttl", one_day.clone()).await.1;
    assert_eq!(too_early["deleted"], 0);
    assert_eq!(raw_file().await["unfinished_count"], 1);

    page.finish().await;
    assert_eq!(raw_file().await["unfinished_count"], 0);
    let details = page.get(&format!("/api/raw-files/{path}")).await;
    assert_eq!(details["records"][0]["state"], "parsed");
    let answer = page.post("/api/raw-ttl", one_day.clone()).await.1;
    assert_eq!(answer, json!({ "deleted": 1, "failed": 0 }));
    let overview = page.get("/api/overview").await;
    assert_eq!(overview["raw_files"][0]["is_deleted"], true);
    assert_eq!(overview["raw_ttl"], one_day);
    assert_eq!(page.find_events("syslog", "").await.len(), 1);
}

#[tokio::test]
async fn stored_events_can_be_searched_and_counted() {
    let page = Page::new().await;
    for text in ["it's here", "100% other"] {
        let log = format!("<13>1 2026-01-15T10:00:00Z host app - - - {text}");
        page.send(log.into()).await;
    }
    page.send(b"not syslog".into()).await;
    let empty = page.get("/api/trends?bucket=day").await;
    assert_eq!(empty["rows"], json!([]));
    page.finish().await;

    for (source_id, text, found) in [
        ("", "", 2),
        ("syslog", "IT%27S", 1),
        ("cloudtrail", "", 0),
        ("", "%27%20OR%201=1", 0),
    ] {
        let events = page.find_events(source_id, text).await;
        assert_eq!(events.len(), found, "{source_id} {text}");
    }
    for bucket in ["hour", "day", "month"] {
        let trends = page.get(&format!("/api/trends?bucket={bucket}")).await;
        let counts = &trends["rows"][0].as_array().unwrap()[1..];
        let expected = [json!("syslog"), json!(3), json!(1), json!(0)];
        assert_eq!(counts, expected, "{bucket}");
    }
}

/// With the real tables and the real query engine.
#[tokio::test]
async fn an_attack_becomes_a_signal_that_shows_its_events() {
    let page = Page::new().await;
    page.assign_pretend_model().await;
    let samples = page.get("/api/samples").await;
    for (source, signals, alerts, events) in [
        ("cloudtrail", 2, 1, 1),
        ("google_workspace", 3, 1, 1),
        ("syslog", 4, 1, 6),
    ] {
        // In raw files of their own.
        for file in samples[source].as_array().unwrap() {
            page.send_to(source, file.as_str().unwrap().into()).await;
            page.finish().await;
        }
        let overview = page.get("/api/overview").await;
        assert_eq!(overview["signal_count"], signals, "{source}");
        let sent = overview["alerts"].as_array().unwrap().iter();
        let mandatory = sent.filter(|row| row["alert"]["kind"] == "mandatory_alert");
        assert_eq!(mandatory.count(), alerts, "{source}");
        let newest = &overview["signals"][0];
        assert_eq!(newest["source_id"], source);
        let id = newest["signal_id"].as_str().unwrap();
        let details = page.get(&format!("/api/signals/{id}")).await;
        assert_eq!(details["signal"], *newest);
        assert_eq!(details["events"]["rows"].as_array().unwrap().len(), events);
    }
    let overview = page.get("/api/overview").await;
    assert_eq!(overview["queues"]["signals"]["waiting"], 0);
    let newest = &overview["signals"][0];
    let signal = page
        .get(&format!(
            "/api/signals/{}",
            newest["signal_id"].as_str().unwrap()
        ))
        .await;
    let case_id = signal["case_id"]
        .as_str()
        .expect("one strong signal opens a case");
    let details = page.get(&format!("/api/cases/{case_id}")).await;
    assert_eq!(details["signals"], json!([newest]));
    assert!(!overview["groups"].as_array().unwrap().is_empty());
    let trends = page.get("/api/trends?bucket=month").await;
    let signals = trends["rows"].as_array().unwrap().iter();
    let signals: i64 = signals.map(|row| row[4].as_i64().unwrap()).sum();
    assert_eq!(signals, 4);
}

/// With the real query. When something is found is tested in the crate `detect`.
#[tokio::test]
async fn weak_signals_of_several_weeks_become_one_signal() {
    let page = Page::new().await;
    let now = SystemClock.now().unix_ms().unwrap();
    let steps = [
        (20, "signin.amazonaws.com", "ConsoleLogin"),
        (16, "signin.amazonaws.com", "ConsoleLogin"),
        (11, "iam.amazonaws.com", "GetAccountAuthorizationDetails"),
        (6, "iam.amazonaws.com", "CreateAccessKey"),
        (2, "iam.amazonaws.com", "CreateAccessKey"),
    ];
    let look = async |told: u64| {
        let answer = page.post("/api/slow-attacks/look", json!({})).await;
        assert_eq!(answer.1, json!({ "told": told, "failed": 0 }));
    };
    for (number, (days_ago, service, operation)) in steps.into_iter().enumerate() {
        look(0).await;
        let time = Timestamp::from_unix_ms(now - days_ago * 24 * 60 * 60 * 1000).unwrap();
        let record = json!({
            "eventTime": time, "eventSource": service, "eventName": operation,
            "eventID": number.to_string(), "errorCode": "Failed",
            "sourceIPAddress": "198.51.100.77",
            "userIdentity": { "type": "IAMUser", "userName": format!("it's {number}") },
        });
        let file = json!({ "Records": [record] }).to_string();
        page.send_to("cloudtrail", file.into()).await;
        page.finish().await;
    }
    look(1).await;
    look(0).await;
    page.finish().await;
    let overview = page.get("/api/overview").await;
    let found = overview["slow_attacks"].as_array().unwrap();
    assert_eq!(found.len(), 1);
    assert_eq!(found[0]["entity"]["value"], "198.51.100.77");
    assert_eq!(
        (&found[0]["signals"], &found[0]["rules"]),
        (&json!(5), &json!(3))
    );
    assert_eq!(overview["signals"][0]["rule_id"], "slow_attack");
    assert_eq!(overview["signal_count"], 6);
}

#[tokio::test]
async fn a_source_that_suddenly_sends_nothing_becomes_one_signal() {
    let page = Page::new().await;
    let check = async |told: u64| {
        let answer = page.post("/api/volumes/check", json!({})).await;
        assert_eq!(answer.1, json!({ "told": told, "failed": 0 }));
    };
    let always_sent = async |source_id: &str, logs: u64| {
        let usual = json!({ "source_id": source_id, "logs_each_hour": logs });
        let (status, _) = page.post("/api/usual-volumes", usual).await;
        assert_eq!(status, StatusCode::NO_CONTENT);
    };
    page.send(b"no log".to_vec()).await;
    page.finish().await;
    check(0).await;
    always_sent("syslog", 500).await;
    always_sent("cloudtrail", 99).await;
    page.finish().await;
    check(1).await;
    check(0).await;
    page.finish().await;
    let overview = page.get("/api/overview").await;
    let found = overview["volume_changes"].as_array().unwrap();
    assert_eq!(found.len(), 1);
    assert_eq!(found[0]["kind"], "drop");
    let volume =
        json!({ "source_id": "syslog", "logs": 0, "usual": [500, 500, 500, 500, 500, 500, 500] });
    assert_eq!(found[0]["volume"], volume);
    assert_eq!(overview["signals"][0]["rule_id"], "volume_drop");
}

/// With the real tables.
#[tokio::test]
async fn logs_are_counted_on_the_days_when_their_source_was_known() {
    let page = Page::new().await;
    let numbers = AtomicU64::new(0);
    let arrived = async |source_id: &str, time: &str, logs: u64, stage: &str| {
        let number = numbers.fetch_add(1, Ordering::Relaxed);
        let stat = json!({
            "schema_version": 1, "trace_id": format!("{number:032}"), "stat_id": number.to_string(),
            "stage": stage, "source_id": source_id, "records_in": logs, "records_out": logs,
            "failures": 0, "skipped": 0, "bytes": 0,
            "window": { "start": format!("2026-01-{time}"), "end": format!("2026-01-{time}") },
        });
        let stat: StageStat = serde_json::from_value(stat).unwrap();
        let stat = serde_json::to_string(&stat).unwrap();
        page.pipeline.queues.stats.send(&stat).await.unwrap();
    };
    // The hour is from 12 to 13 on the 20th.
    arrived("old", "10T12:00:00.000Z", 9, "ingest").await;
    arrived("old", "18T12:30:00.000Z", 5, "ingest").await;
    arrived("old", "18T12:59:59.999Z", 6, "ingest").await;
    arrived("old", "18T13:00:00.000Z", 7, "ingest").await;
    arrived("old", "20T12:00:00.000Z", 2, "ingest").await;
    arrived("old", "20T12:00:00.000Z", 100, "parse").await;
    arrived("old", "20T11:59:59.999Z", 3, "ingest").await;
    arrived("just_in_time", "18T12:00:00.000Z", 4, "ingest").await;
    arrived("too_late", "18T12:00:00.001Z", 4, "ingest").await;
    arrived("forgotten", "10T11:59:59.999Z", 4, "ingest").await;
    page.finish().await;

    let stored = QueriedEvents {
        engine: page.pipeline.query_engine.clone(),
        max_cost: Microusd::from(0),
    };
    let window = TimeWindow {
        start: "2026-01-20T12:00:00.000Z".parse().unwrap(),
        end: "2026-01-20T13:00:00.000Z".parse().unwrap(),
    };
    let trace_id = "0".repeat(32).parse().unwrap();
    let volumes = stored.volumes(&window, 5, &trace_id).await.unwrap();
    let found: Vec<_> = volumes
        .iter()
        .map(|it| (it.source_id.as_str(), it.logs, it.usual.as_slice()))
        .collect();
    let expected: [(&str, u64, &[u64]); 3] = [
        ("just_in_time", 0, &[0, 4]),
        ("old", 2, &[0, 11, 0, 0, 0]),
        ("too_late", 0, &[0]),
    ];
    assert_eq!(found, expected);
}

/// With the real index and the finished program V14.
#[tokio::test]
async fn a_search_about_one_host_skips_files_and_misses_nothing() {
    let page = Page::new().await;
    let search = async |host: &str| {
        let query = format!("source_id=&text=&entity_type=hostname&entity_value={host}");
        let found = page.get(&format!("/api/events?{query}")).await;
        let read_all = found["read_bytes"] == found["all_bytes"];
        (found["rows"].as_array().unwrap().len(), read_all)
    };
    for host in ["web-1", "web-2", "web-1"] {
        let log = format!("<13>1 2026-01-15T10:00:00Z {host} app - - - text of {host}");
        page.send(log.into()).await;
        page.finish().await;
    }
    assert_eq!(search("WEB-1").await, (2, true));
    let update = page.pipeline.update_value_index().await.unwrap();
    assert_eq!((update.added, update.removed), (3, 0));
    assert_eq!(search("WEB-1").await, (2, false));
    assert_eq!(search("web").await, (0, false));
    assert_eq!(search("").await, (3, true));

    page.send(b"<13>1 2026-01-15T10:00:00Z web-1 app - - - not in the index".into())
        .await;
    page.finish().await;
    assert_eq!(search("web-1").await, (3, false));
}

#[tokio::test]
async fn a_person_can_give_up_a_log_so_that_its_raw_file_goes() {
    let page = Page::new().await;
    page.send(b"not syslog".into()).await;
    page.finish().await;
    let raw_file = page.get("/api/overview").await["raw_files"][0].clone();
    let path = raw_file["path"].as_str().unwrap();
    let details = async || page.get(&format!("/api/raw-files/{path}")).await;
    let seen = details().await;
    assert_eq!(seen["records"][0]["can_be_given_up"], true, "{seen}");
    page.make_old(path).await;
    let one_day = json!({ "kind": "days", "days": 1 });
    let (_, kept) = page.post("/api/raw-ttl", one_day.clone()).await;
    assert_eq!(kept["deleted"], 0);

    let log = json!({
        "source_id": "syslog", "path": path, "record_index": 0,
        "promotion_seq": seen["promotion_seq"],
    });
    let (status, _) = page.post("/api/given-up-logs", log.clone()).await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    assert_eq!(details().await["records"][0]["state"], "discarded");
    let (status, _) = page.post("/api/given-up-logs", log).await;
    assert_eq!(status, StatusCode::CONFLICT);
    let (_, report) = page.post("/api/raw-ttl", one_day).await;
    assert_eq!(report["deleted"], 1);
}

/// With the real tables.
#[tokio::test]
async fn logs_can_be_stored_and_read_again_while_files_are_merged() {
    let page = Page::new().await;
    let send = async |number: u32| {
        let log = format!("<13>1 2026-01-15T10:00:00Z host app - - - log {number}");
        page.send(log.into()).await;
        page.finish().await;
    };
    let event_files = async || {
        let tables = page.get("/api/tables").await;
        let mut tables = tables.as_array().unwrap().iter();
        tables.find(|table| table["table"] == "events").unwrap()["files"].clone()
    };
    for number in 0..10 {
        send(number).await;
    }
    assert_eq!(event_files().await, 10);
    let (_, report) = page.post("/api/tables/merge", Value::Null).await;
    assert!(report["merged"].as_u64().unwrap() >= 10, "{report}");
    assert_eq!(event_files().await, 1);
    assert_eq!(page.find_events("", "").await.len(), 10);

    // The committer must notice that the table changed, and the replay must find rows in the merged file.
    send(10).await;
    let replay = json!({ "days": 1 });
    let (_, replayed) = page.post("/api/parsers/syslog/replay", replay).await;
    assert_eq!(replayed["raw_files"], 11);
    let merging = async {
        for _ in 0..5 {
            page.pipeline.merge_small_files().await.unwrap();
        }
    };
    tokio::join!(page.finish(), merging);
    assert_eq!(page.find_events("", "").await.len(), 11);
}

#[tokio::test]
async fn only_different_weak_signals_in_the_window_count() {
    let page = Page::new().await;
    // Each row has another one, as if a signal was sent again by somebody else.
    let trace_ids = AtomicU64::new(0);
    let send = async |value: &str, signal: &str, rule_id: &str, severity: &str, time: &str| {
        let row = json!({
            "schema_version": 1, "entity_type": "user",
            "trace_id": format!("{:032}", trace_ids.fetch_add(1, Ordering::Relaxed)),
            "entity_value": value, "event_time": format!("2026-01-{time}"),
            "signal_id": sha256(signal.as_bytes()), "source_id": format!("source_{rule_id}"),
            "rule_id": rule_id, "severity": severity,
        });
        let row: SignalEntity = serde_json::from_value(row).unwrap();
        let row = serde_json::to_string(&row).unwrap();
        page.pipeline.queues.entity_rows.send(&row).await.unwrap();
        page.finish().await;
    };
    for value in ["it's a", "b"] {
        send(value, "1", "x", "low", "10T00:00:00.000Z").await;
        send(value, "2", "y", "low", "19T23:59:59.999Z").await;
    }
    send("b", "8", "y", "low", "12T00:00:00.000Z").await;
    // None of these is another weak signal.
    send("b", "2", "y", "low", "19T23:59:59.999Z").await;
    send("b", "3", "z", "informational", "15T00:00:00.000Z").await;
    send("b", "4", "z", "medium", "15T00:00:00.000Z").await;
    send("b", "5", "slow_attack", "low", "15T00:00:00.000Z").await;
    send("b", "6", "z", "low", "09T23:59:59.999Z").await;
    send("b", "7", "z", "low", "20T00:00:00.000Z").await;

    let stored = QueriedEvents {
        engine: page.pipeline.query_engine.clone(),
        max_cost: Microusd::from(0),
    };
    let window = TimeWindow {
        start: "2026-01-10T00:00:00.000Z".parse().unwrap(),
        end: "2026-01-20T00:00:00.000Z".parse().unwrap(),
    };
    let trace_id = "0".repeat(32).parse().unwrap();
    let suspects = async |signals, rules| {
        let enough = EnoughSignals { signals, rules };
        stored.suspects(&window, enough, &trace_id).await.unwrap()
    };
    let found = suspects(2, 2).await;
    let found: Vec<_> = found
        .iter()
        .map(|it| (it.entity.value.as_str(), it.signals, it.rules))
        .collect();
    assert_eq!(found, [("b", 3, 2), ("it's a", 2, 2)]);
    assert_eq!(suspects(2, 2).await[0].source_id.as_str(), "source_y");
    assert_eq!(suspects(4, 2).await, []);
    assert_eq!(suspects(2, 3).await, []);
}

/// With the real query for the last arrival. The silence itself is tested in the crate `detect`.
#[tokio::test]
async fn somebody_can_be_watched_and_retired() {
    let page = Page::new().await;
    page.send(b"<13>1 2026-01-15T10:00:00Z web-1 app - - - text".into())
        .await;
    for (hostname, is_retired) in [
        (json!("web-1"), false),
        (Value::Null, false),
        (Value::Null, true),
    ] {
        let request = json!({
            "source_id": "syslog", "hostname": hostname, "silent_after_minutes": 5,
            "is_retired": is_retired,
        });
        let answer = page.post("/api/watch", request).await;
        assert_eq!(answer.0, StatusCode::NO_CONTENT);
    }
    page.finish().await;
    let overview = page.get("/api/overview").await;
    let watched = overview["watched"].as_array().unwrap();
    assert_eq!(watched.len(), 2);
    assert_eq!(watched[0]["sender"]["is_retired"], true);
    assert_eq!(watched[1]["sender"]["entity"]["value"], "web-1");
    assert_eq!(watched[1]["silence"], Value::Null);
}

#[tokio::test]
async fn the_last_arrival_of_each_sender_is_found() {
    let page = Page::new().await;
    page.send(b"<13>1 2020-01-15T10:00:00Z web-1 app - - - it's old".into())
        .await;
    page.finish().await;
    let stored = QueriedEvents {
        engine: page.pipeline.query_engine.clone(),
        max_cost: Microusd::from(0),
    };
    let sender = |source: &str, hostname: Option<&str>| -> ExpectedSender {
        let mut sender = json!({
            "schema_version": 1, "source_id": source, "silent_after_minutes": 5,
            "expected_since": "2020-01-01T00:00:00.000Z", "is_retired": false,
        });
        if let Some(hostname) = hostname {
            sender["entity"] = json!({ "type": "hostname", "value": hostname });
        }
        serde_json::from_value(sender).unwrap()
    };
    let senders = [
        sender("syslog", Some("it's not there")),
        sender("syslog", Some("web-1")),
        sender("cloudtrail", None),
        sender("syslog", None),
    ];
    let trace_id = "0".repeat(32).parse().unwrap();
    let arrivals = stored.last_arrivals(&senders, &trace_id).await.unwrap();
    assert_eq!(arrivals[0], None);
    assert_eq!(arrivals[2], None);
    // Not the time in the log, which says 2020.
    assert!(arrivals[1].as_ref().unwrap().as_str() > "2026");
    assert_eq!(arrivals[1], arrivals[3]);
}

#[tokio::test]
async fn a_cost_over_the_budget_reaches_the_channels() {
    let page = Page::new().await;
    let budget = json!({
        "schema_version": 1, "scope": { "kind": "total" }, "daily_limit_microusd": 100,
        "alert_percents": [50], "alert_every_percent_after": 50,
    });
    let answer = page.post("/api/budgets", budget).await;
    assert_eq!(answer.0, StatusCode::NO_CONTENT);
    let cost = json!({ "stage": "investigate", "source_id": null, "cost_microusd": 60 });
    let answer = page.post("/api/costs", cost).await;
    assert_eq!(answer.0, StatusCode::NO_CONTENT);
    page.finish().await;

    let overview = page.get("/api/overview").await;
    let spent = &overview["budgets"][0]["spent"];
    assert_eq!(spent["today_microusd"], 60);
    assert_eq!(spent["alerted_today"], 50);
    let row = &overview["alerts"][0];
    assert_eq!(row["told"], json!(["This page"]));
    let received = overview["received_alerts"].as_array().unwrap();
    assert_eq!(received.len(), 1);
    assert_eq!(received[0]["alert_id"], row["alert"]["alert_id"]);
}

#[tokio::test]
async fn an_assigned_model_reviews_the_weak_groups() {
    let page = Page::new().await;
    let permissions =
        |may_receive: bool| json!({ "enabled": true, "may_receive_log_content": may_receive });
    let path = "/api/models/pretend-model/permissions";
    page.post(path, permissions(false)).await;
    let (status, answer) = page.assign_pretend_model().await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{answer}");
    page.post(path, permissions(true)).await;
    let (status, answer) = page.assign_pretend_model().await;
    assert_eq!(status, StatusCode::NO_CONTENT, "{answer}");

    let samples = page.get("/api/samples").await;
    for file in samples["cloudtrail"].as_array().unwrap() {
        page.send_to("cloudtrail", file.as_str().unwrap().into())
            .await;
    }
    page.finish().await;
    let overview = page.get("/api/overview").await;
    assert_eq!(overview["unreviewed_count"], 0);
    let weak = &overview["groups"][0];
    assert_eq!(weak["model_result"], "do_not_escalate");
    let reason = weak["reason"].as_str().unwrap();
    assert!(reason.starts_with("Pretend answer: only one rule"));
    assert_eq!(overview["assignments"][0]["primary"], "pretend-model");
    assert_eq!(
        overview["use_of_models"]["pretend-model"]["cost_microusd"],
        0
    );
}

/// With the real tables and the real query engine.
#[tokio::test]
async fn an_assigned_model_investigates_a_case() {
    let page = Page::new().await;
    page.assign_pretend_model().await;
    let samples = page.get("/api/samples").await;
    for file in samples["syslog"].as_array().unwrap() {
        page.send_to("syslog", file.as_str().unwrap().into()).await;
    }
    page.finish().await;
    let row = page.get("/api/overview").await["cases"][0].clone();
    assert_eq!(
        (&row["is_waiting"], &row["report_status"]),
        (&json!(true), &json!(null))
    );
    let (status, answer) = page.assign_pretend_model_to("investigate_simple").await;
    assert_eq!(status, StatusCode::NO_CONTENT, "{answer}");
    page.finish().await;

    let overview = page.get("/api/overview").await;
    let row = &overview["cases"][0];
    assert_eq!(row["report_status"], "root_cause_found", "{row}");
    assert_eq!(row["is_waiting"], false);
    let case_id = row["case"]["case_id"].as_str().unwrap();
    let details = page.get(&format!("/api/cases/{case_id}")).await;
    let evidence = details["report"]["report"]["evidence"][0].clone();
    let claim = evidence["claim"].as_str().unwrap();
    assert!(
        !claim.contains(" 0 "),
        "the queries found the signals and their events: {claim}"
    );
    let path = evidence["queries"][1]["result_path"].as_str().unwrap();
    let result = page.get(&format!("/api/results/{path}")).await;
    assert_eq!(result["sql"], evidence["queries"][1]["query"]);
    assert!(!result["rows"].as_array().unwrap().is_empty());
    let alerts = overview["alerts"].as_array().unwrap().iter();
    let mut kinds = alerts.map(|row| row["alert"]["kind"].as_str().unwrap());
    assert!(kinds.any(|kind| kind == "report_ready"));
}

#[tokio::test]
async fn a_person_closes_a_case_and_another_attack_opens_it_again() {
    let page = Page::new().await;
    let samples = page.get("/api/samples").await;
    let attack: Vec<&str> = samples["syslog"]
        .as_array()
        .unwrap()
        .iter()
        .map(|it| it.as_str().unwrap())
        .collect();
    for file in &attack {
        page.send_to("syslog", (*file).into()).await;
    }
    page.finish().await;
    let row = page.get("/api/overview").await["cases"][0].clone();
    assert_eq!(row["status"]["is_closed"], false);
    let path = format!("/api/cases/{}", row["case"]["case_id"].as_str().unwrap());
    let seen = page.get(&path).await["status"]["changes"].as_u64().unwrap();
    let verdict = |changes_seen: u64| json!({ "label": "false_positive", "note": "a <b>test</b>", "changes_seen": changes_seen });
    let (status, answer) = page
        .post(&format!("{path}/verdict"), verdict(seen - 1))
        .await;
    assert_eq!(status, StatusCode::CONFLICT, "{answer}");
    let (status, answer) = page.post(&format!("{path}/verdict"), verdict(seen)).await;
    assert_eq!(status, StatusCode::NO_CONTENT, "{answer}");
    page.finish().await;
    let status = page.get(&path).await["status"].clone();
    assert_eq!(status["is_closed"], true);
    assert_eq!(status["verdict"]["note"], "a <b>test</b>");

    // Ten minutes later, so that it is another window of the rule.
    for file in &attack {
        page.send_to("syslog", file.replace("T12:0", "T12:1").into())
            .await;
    }
    page.finish().await;
    let details = page.get(&path).await;
    assert_eq!(details["status"]["is_closed"], false, "{details}");
    let history = details["case"]["history"].as_array().unwrap().iter();
    let changes: Vec<&str> = history.map(|it| it["change"].as_str().unwrap()).collect();
    for change in ["verdict_recorded", "closed", "reopened"] {
        assert!(changes.contains(&change), "{changes:?}");
    }
}

#[tokio::test]
async fn a_model_hears_of_columns_that_exist() {
    let page = Page::new().await;
    for table in investigate::TABLES.lines() {
        let (name, columns) = table.split_once(": ").unwrap();
        let request = serde_json::from_value(json!({
            "context": {
                "request_id": "a-test", "trace_id": "0123456789abcdef0123456789abcdef", "stage": "investigate",
            },
            "sql": format!("SELECT {columns} FROM {name}"),
            "max_cost_microusd": 0,
        }))
        .unwrap();
        let engine = &*page.pipeline.query_engine;
        let query_id = run_to_end(engine, &request).await.unwrap();
        engine.results(&query_id, None).await.unwrap();
    }
}

#[tokio::test]
async fn a_model_can_be_added_but_gets_no_log_content_at_first() {
    let page = Page::new().await;
    let model = json!({
        "name": "opus", "model_id": "claude-opus-5-6", "api_key": "a-secret",
        "input_microusd_per_million_tokens": 4_000_000,
        "output_microusd_per_million_tokens": 20_000_000, "context_limit_tokens": 1_000_000,
    });
    let (status, answer) = page.post("/api/models", model.clone()).await;
    assert_eq!(status, StatusCode::NO_CONTENT, "{answer}");
    let (status, _) = page.post("/api/models", model).await;
    assert_ne!(status, StatusCode::NO_CONTENT, "the name is taken");
    let overview = page.get("/api/overview").await;
    assert!(!overview.to_string().contains("a-secret"));
    assert_eq!(overview["models"][0]["name"], "opus");
    assert_eq!(overview["models"][0]["may_receive_log_content"], false);
}

#[tokio::test]
async fn a_channel_can_be_added_tried_and_disabled() {
    let page = Page::new().await;
    let unused = "https://127.0.0.1:1/a-secret";
    let channel =
        |text: &str| json!({ "name": "Chat", "url": unused, "payload": { "text": text } });
    let refused = page.post("/api/channels", channel("{{titel}}")).await;
    assert_eq!(refused.0, StatusCode::BAD_REQUEST);
    let (status, added) = page.post("/api/channels", channel("{{title}}")).await;
    assert_eq!(status, StatusCode::OK);
    let id = added["channel_id"].as_str().unwrap();

    let own = page.post("/api/channels/this-page/try", Value::Null).await;
    assert_eq!(own.0, StatusCode::NO_CONTENT);
    let path = format!("/api/channels/{id}/try");
    let (status, answer) = page.post(&path, Value::Null).await;
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
    assert!(!answer.to_string().contains("a-secret"));

    let path = format!("/api/channels/{id}/enabled");
    let answer = page.post(&path, json!(false)).await;
    assert_eq!(answer.0, StatusCode::NO_CONTENT);
    let overview = page.get("/api/overview").await;
    assert!(!overview.to_string().contains("a-secret"));
    let channels = overview["channels"].as_array().unwrap();
    let enabled: BTreeMap<_, _> = channels
        .iter()
        .map(|it| (it["name"].as_str().unwrap(), it["enabled"] == true))
        .collect();
    assert_eq!(
        enabled,
        BTreeMap::from([("Chat", false), ("This page", true)])
    );
    let text = overview["received_alerts"][0]["text"].as_str().unwrap();
    assert!(text.starts_with("This is a test"));
}

#[tokio::test]
async fn an_unknown_item_is_not_found() {
    let page = Page::new().await;
    for path in [
        "/api/signals/7",
        "/api/cases/7",
        "/api/requests/7",
        "/api/raw-files/raw/syslog/none",
        "/api/raw-files/x",
    ] {
        let request = Request::get(path).body(Body::empty()).unwrap();
        assert_eq!(page.call(request).await.0, StatusCode::NOT_FOUND, "{path}");
    }
}

/// A log format changes, so its logs fail. A person repairs the parser, and the old logs become events.
#[tokio::test]
async fn a_repaired_parser_brings_back_the_logs_that_failed() {
    let page = Page::new().await;
    page.send(b"NEW FORMAT: hello".to_vec()).await;
    page.finish().await;
    let totals = page.get("/api/overview").await["totals"][0].clone();
    assert_eq!(totals["parse_failures"], 1);

    let starter = page.get("/api/parsers/syslog").await["versions"][0]["program"].clone();
    let starter = starter.as_str().unwrap();
    let repaired = format!(
        r#".body = replace(string!(.body), "NEW FORMAT: ", "<13>1 2026-01-15T10:00:00Z host app - - - ")
{starter}"#
    );
    let sample = "NEW FORMAT: a sample";
    let (status, answer) = page
        .post(
            "/api/parsers/syslog/check",
            json!({ "program": starter, "sample": sample }),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{answer}");
    let (status, answer) = page
        .post("/api/parsers/syslog/promote", json!({ "program": "[]" }))
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(answer["promotion_seq"], Value::Null);

    let new = json!({ "program": repaired, "sample": sample });
    let (_, checked) = page.post("/api/parsers/syslog/check", new.clone()).await;
    assert_eq!(
        checked["events"][0]["ocsf"]["message"], "a sample",
        "{checked}"
    );
    assert_eq!(page.get("/api/parsers/syslog").await["test_count"], 0);
    let (_, promoted) = page.post("/api/parsers/syslog/promote", new).await;
    assert_eq!(promoted["promotion_seq"], 2, "{promoted}");
    let (_, replayed) = page
        .post("/api/parsers/syslog/replay", json!({ "days": 1 }))
        .await;
    assert_eq!(replayed["raw_files"], 1);
    page.finish().await;

    let overview = page.get("/api/overview").await;
    assert_eq!(overview["totals"][0]["parse_failures"], 0);
    let path = overview["raw_files"][0]["path"].as_str().unwrap();
    let file = page.get(&format!("/api/raw-files/{path}")).await;
    assert_eq!(file["records"][0]["events"][0]["ocsf"]["message"], "hello");
    assert_eq!(file["records"][0]["failure"], Value::Null);
    assert_eq!(page.find_events("", "hello").await.len(), 1);

    let (_, back) = page
        .post("/api/parsers/syslog/roll-back", json!({ "to": 1 }))
        .await;
    assert_eq!(back["promotion_seq"], 3);
    let parsers = page.get("/api/parsers/syslog").await;
    assert_eq!(parsers["versions"][0]["restores"], 1);
    assert_eq!(parsers["test_count"], 1);
}

/// The page shows each step: the logs that fail, the parser that AI wrote, and the events.
#[tokio::test]
async fn an_assigned_model_repairs_a_parser() {
    let page = Page::new().await;
    page.send(b"NEW FORMAT: <b>hello</b>".to_vec()).await;
    page.finish().await;
    let unread = page.get("/api/parsers/syslog").await["unread"].clone();
    assert_eq!(unread["waits_for"], "model", "{unread}");
    assert_eq!(unread["causes"][0]["given_up"], Value::Null);

    let (status, _) = page.assign_pretend_model_to("parser_repair").await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    page.finish().await;
    page.finish().await;

    let parsers = page.get("/api/parsers/syslog").await;
    assert_eq!(parsers["versions"][0]["written_by_ai"], true, "{parsers}");
    assert_eq!(parsers["unread"], Value::Null);
    assert_eq!(parsers["test_count"], 1);
    let overview = page.get("/api/overview").await;
    assert_eq!(overview["totals"][0]["parse_failures"], 0);
    assert_eq!(page.find_events("", "hello").await.len(), 1);
}

/// Its messages could be lost by a stage that does not understand them.
#[tokio::test]
async fn data_of_another_version_is_refused() {
    let folder = TempDir::new().unwrap();
    std::fs::write(folder.path().join("local.db"), "").unwrap();
    let settings = PipelineSettings {
        data: folder.path().to_owned(),
        batch_interval: Duration::ZERO,
        wait_for_more: Duration::ZERO,
        storage_worker: PathBuf::new(),
        programs: built_programs(),
        parser_sandbox: parser_sandbox(env!("CARGO_BIN_EXE_local-pipeline").into()),
        model_providers: model_providers(),
    };
    let Err(error) = LocalPipeline::open(settings).await else {
        panic!("it was opened");
    };
    assert!(error.to_string().contains("another version"), "{error}");
}

#[tokio::test]
async fn a_person_can_try_a_sigma_rule_and_save_it() {
    let page = Page::new().await;
    let sigma = json!({ "sigma": "
title: Many logins fail
id: failed-logins
level: medium
logsource: { product: aws, service: cloudtrail }
detection:
  failed: { eventName: ConsoleLogin, errorMessage: Failed authentication }
  condition: failed
" });
    let log = json!({ "Records": [{
        "eventName": "ConsoleLogin", "eventSource": "signin.amazonaws.com",
        "eventTime": SystemClock.now(), "eventVersion": "1.09", "eventID": "e-1",
        "errorMessage": "Failed authentication", "awsRegion": "us-east-1",
        "userIdentity": { "type": "IAMUser", "userName": "alice" },
        "responseElements": { "ConsoleLogin": "Failure" },
    }] });
    page.send_to("cloudtrail", log.to_string().into()).await;
    page.finish().await;
    let (status, trial) = page.post("/api/rules/try", sigma.clone()).await;
    assert_eq!(status, StatusCode::OK, "{trial}");
    assert_eq!(
        (&trial["events"], &trial["matches"]),
        (&json!(1), &json!(1))
    );
    assert_eq!(trial["examples"][0]["ocsf"]["user"]["name"], "alice");

    let (status, saved) = page.post("/api/rules", sigma).await;
    assert_eq!(
        (status, &saved["rule_version"]),
        (StatusCode::OK, &json!(1))
    );
    let mut again = log.clone();
    again["Records"][0]["eventID"] = json!("e-2");
    page.send_to("cloudtrail", again.to_string().into()).await;
    page.finish().await;
    let signals = async || {
        let overview = page.get("/api/overview").await;
        let signals = overview["signals"].as_array().unwrap().clone();
        let own = signals
            .iter()
            .filter(|signal| signal["rule_id"] == "sigma_failed-logins");
        own.count()
    };
    assert_eq!(signals().await, 1);

    let (status, _) = page
        .post("/api/rules/sigma_failed-logins/on", json!(false))
        .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let rules = page.get("/api/rules").await;
    let own = rules.as_array().unwrap().last().unwrap();
    assert_eq!(
        (&own["rule"]["rule_id"], &own["is_on"]),
        (&json!("sigma_failed-logins"), &json!(false))
    );
    again["Records"][0]["eventID"] = json!("e-3");
    page.send_to("cloudtrail", again.to_string().into()).await;
    page.finish().await;
    assert_eq!(signals().await, 1);

    let (status, refused) = page
        .post("/api/rules", json!({ "sigma": "title: x" }))
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert!(
        refused["error"]
            .as_str()
            .unwrap()
            .starts_with("this is not a Sigma rule")
    );
    let (status, _) = page.post("/api/rules/nobody/on", json!(false)).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}
