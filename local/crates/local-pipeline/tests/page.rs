use std::collections::{BTreeMap, BTreeSet};
#[path = "page/ingestion.rs"]
mod ingestion;

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use axum::Router;
use axum::body::{Body, to_bytes};
use axum::http::{Method, Request, StatusCode};
use decision_programs::built_programs;
use detect::{EnoughSignals, LogSpending, QueriedEvents, StoredEvents, Volumes, WeakSignals};
use local_pipeline::{
    AlarmListener, HeardAlarms, LOCAL_CREDENTIAL, LocalPipeline, PipelineSettings, model_providers,
    router,
};
use pipeline::{Stage, parser_sandbox};
use serde_json::{Value, json};
use siem_contracts::SystemClock;
use siem_contracts::identity::sha256;
use siem_contracts::interfaces::{Clock, Kv, QueryEngine, Queue};
use siem_contracts::last_arrivals::last_arrivals;
use siem_contracts::own_logs::{OwnLog, UNSENT_LOGS};
use siem_contracts::query::run_to_end;
use siem_contracts::settings::all_records;
use siem_contracts::table_parts::{FIRST_PART, TablePart};
use siem_contracts::testing::accept_old_logs;
use siem_contracts::{
    BlobPath, Event, ExpectedSender, Microusd, SignalEntity, StageStat, TableName, TimeWindow,
    Timestamp, kv_keys,
};
use sign_in::PageAddress;
use sign_in::testing::SignedIn;
use table_rows::event_rows;
use tempfile::TempDir;
use tokio::net::TcpListener;
use tower::ServiceExt;
use tracing_subscriber::layer::SubscriberExt;
use tracing_subscriber::util::SubscriberInitExt;

/// The starter parsers are version 1. The settings of [`accept_old_logs`] make this one.
const FIRST_VERSION: u64 = 2;
const PERSON: &str = "alex";
const SMALL: &str = "<13>1 2026-01-15T10:00:00Z host app - - - <b>small</b>";

fn all_time() -> Value {
    json!({ "start": "2000-01-01T00:00:00.000Z", "end": "2100-01-01T00:00:00.000Z" })
}

struct Page {
    _folder: TempDir,
    pipeline: Arc<LocalPipeline>,
    router: Router,
    person: SignedIn,
    alarms: HeardAlarms,
}

impl Page {
    async fn new() -> Self {
        let folder = TempDir::new().unwrap();
        let settings = PipelineSettings {
            data: folder.path().to_owned(),
            page: PageAddress::new("http://127.0.0.1:4600").unwrap(),
            batch_interval: Duration::ZERO,
            wait_for_more: Duration::ZERO,
            storage_worker: PathBuf::from(env!("CARGO_MANIFEST_DIR"))
                .join("../../../.venv/bin/storage-worker"),
            programs: built_programs(),
            parser_sandbox: parser_sandbox(env!("CARGO_BIN_EXE_local-pipeline").into()),
            model_providers: model_providers(),
        };
        let pipeline = Arc::new(LocalPipeline::open(settings).await.unwrap());
        let alarms = HeardAlarms::default();
        let router = router(pipeline.clone(), alarms.clone());
        let page = Self {
            _folder: folder,
            person: SignedIn::as_first_person(&pipeline.sign_in, PERSON).await,
            pipeline,
            router,
            alarms,
        };
        page.serve().await;
        accept_old_logs(&*page.pipeline.kv).await;
        let promoter = &page.pipeline.parser_promoter;
        promoter.apply_settings().await.unwrap();
        page
    }

    /// Alerts and test logs come in over the network, unlike everything that a test asks for.
    async fn serve(&self) -> SocketAddr {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        self.pipeline.show_alerts_at(address).await.unwrap();
        let router = self.router.clone();
        tokio::spawn(async move { axum::serve(listener, router).await });
        address
    }

    async fn call(&self, request: Request<Body>) -> (StatusCode, Value) {
        let response = self.router.clone().oneshot(request).await.unwrap();
        let status = response.status();
        let body = to_bytes(response.into_body(), usize::MAX).await.unwrap();
        (status, serde_json::from_slice(&body).unwrap_or_default())
    }

    async fn get(&self, path: &str) -> Value {
        let (status, answer) = self
            .call(
                self.person
                    .ask(Request::get(path))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{path}: {answer}");
        answer
    }

    async fn find_events(&self, source_id: &str, text: &str) -> Vec<Value> {
        let source_id = (!source_id.is_empty()).then_some(source_id);
        let search =
            json!({ "source_id": source_id, "text": text, "value": "", "window": all_time() });
        let (status, found) = self.post("/api/events/search", search).await;
        assert_eq!(status, StatusCode::OK, "{found}");
        found["rows"].as_array().unwrap().clone()
    }

    /// With the real query engine, as a stage would ask.
    async fn query(&self, sql: &str) -> Vec<Vec<Value>> {
        let request = serde_json::from_value(json!({
            "context": {
                "request_id": "a-test", "trace_id": "0".repeat(32), "stage": "investigate",
            },
            "sql": sql,
            "max_cost_microusd": 0,
        }))
        .unwrap();
        let engine = &*self.pipeline.query_engine;
        let query_id = run_to_end(engine, &request).await.unwrap();
        engine.results(&query_id, None).await.unwrap().rows
    }

    async fn post(&self, path: &str, body: Value) -> (StatusCode, Value) {
        let request = self
            .person
            .ask(Request::post(path))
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
        self.assign(task, "pretend-model").await
    }

    async fn assign(&self, task: &str, model: &str) -> (StatusCode, Value) {
        let assign = json!({ "task": task, "primary": model, "fallback": null });
        self.post("/api/assignments", assign).await
    }

    async fn accept_parsers_from(&self, confidence: &str) {
        let setting = json!({
            "schema_version": 1,
            "scope": { "kind": "global" },
            "automatic_from": confidence,
        });
        let (status, _) = self.post("/api/parser-acceptance", setting).await;
        assert_eq!(status, StatusCode::NO_CONTENT);
    }

    async fn finish(&self) {
        while self.pipeline.step().await.unwrap() > 0 {}
    }

    /// As if a parser had made them of this raw object.
    async fn store_events(&self, raw_object_id: &str, events: &[Event]) {
        let rows = event_rows(events).unwrap();
        let writer = &self.pipeline.rows;
        let files = writer.write(
            TablePart::first_of(TableName::Events),
            raw_object_id,
            vec![rows],
        );
        let files = files.await.unwrap();
        let parsed = json!({
            "schema_version": 1, "trace_id": "0".repeat(32), "source_id": "syslog",
            "newest_received_at": events[0].received_at,
            "raw_object_id": raw_object_id, "raw_object_path": format!("raw/syslog/{raw_object_id}"), "table_part": 0,
            "parser_id": "p", "promotion_seq": events[0].promotion_seq, "event_files": files,
            "failure_files": [],
            "event_count": events.len(), "failure_count": 0, "record_states": "p",
        });
        self.pipeline
            .queues
            .parsed
            .of(FIRST_PART)
            .send(&parsed.to_string())
            .await
            .unwrap();
        self.finish().await;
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
        status["raw_object"]["newest_received_at"] = json!("2020-01-01T00:00:00.000Z");
        let value = status.to_string();
        let kv = &self.pipeline.kv;
        let written = kv.compare_and_set(&key, &record.version, &value, None);
        written.await.unwrap();
    }
}

fn keep_for_a_day() -> Value {
    json!({
        "schema_version": 1, "scope": { "kind": "global" },
        "raw_ttl": { "kind": "days", "days": 1 },
    })
}

#[tokio::test]
async fn a_raw_file_is_deleted_only_once_all_of_it_is_stored() {
    let page = Page::new().await;
    page.send(SMALL.into()).await;
    page.pipeline.step().await.unwrap();
    let raw_file = async || page.get("/api/overview").await["raw_files"][0].clone();
    let path = raw_file().await["path"].as_str().unwrap().to_owned();
    page.make_old(&path).await;
    let one_day = keep_for_a_day();
    let too_early = page.post("/api/raw-ttl", one_day.clone()).await.1;
    assert_eq!(too_early["deleted"], 0);
    assert_eq!(raw_file().await["unfinished_count"], 1);

    page.finish().await;
    assert_eq!(raw_file().await["unfinished_count"], 0);
    let details = page.get(&format!("/api/raw-files/{path}")).await;
    assert_eq!(details["records"][0]["state"], "parsed");
    let preview = page.post("/api/raw-ttl/preview", one_day.clone()).await.1;
    assert_eq!(preview, json!({ "files": 1, "records": 1 }));
    assert_eq!(raw_file().await["is_deleted"], false);
    let answer = page.post("/api/raw-ttl", one_day.clone()).await.1;
    assert_eq!(answer, json!({ "deleted": 1, "failed": 0 }));
    let overview = page.get("/api/overview").await;
    assert_eq!(overview["raw_files"][0]["is_deleted"], true);
    let settings = page.get("/api/settings").await;
    assert_eq!(settings["raw_ttls"], json!([one_day]));
    assert_eq!(page.find_events("syslog", "").await.len(), 1);
}

#[tokio::test]
async fn a_source_can_have_group_fields_of_its_own() {
    let page = Page::new().await;
    let own = json!({
        "schema_version": 1, "scope": { "kind": "source", "source_id": "syslog" },
        "group_fields": [{ "field": "device.hostname", "entity_type": "machine" }],
    });
    let entities_at = async |hour: u8| {
        let log = format!("<13>1 2026-01-15T{hour}:00:00Z web-1 app - - - text");
        page.send(log.into()).await;
        page.finish().await;
        let sql = "SELECT entities FROM events_current ORDER BY event_time DESC LIMIT 1";
        page.query(sql).await[0][0].clone()
    };
    let hostname = json!([{ "type": "hostname", "value": "web-1" }]);
    assert_eq!(entities_at(10).await, hostname);
    assert_eq!(page.post("/api/group-fields", own.clone()).await.0, 204);
    let settings = page.get("/api/ingestion").await;
    let all = settings["group_fields"].as_array().unwrap();
    assert!(all.contains(&own), "{all:?}");
    let machine = json!([{ "type": "machine", "value": "web-1" }]);
    assert_eq!(entities_at(11).await, machine);
    let reset = page.post("/api/group-fields/reset", json!("syslog")).await;
    assert_eq!(reset.0, 204);
    assert_eq!(entities_at(12).await, hostname);
}

#[tokio::test]
async fn a_person_changes_how_signals_are_grouped() {
    let page = Page::new().await;
    let grouping = |scope: Value, keep_severe: u64| {
        json!({
            "schema_version": 1, "scope": scope, "window_hours": 1,
            "keep_severe": keep_severe, "keep_newest": 1000,
        })
    };
    let (everything, ip) = (
        json!({ "kind": "global" }),
        json!({ "kind": "entity_type", "entity_type": "ip" }),
    );
    let settings = async || page.get("/api/settings").await;
    let changes_before = settings().await["changes"].as_array().unwrap().len();
    let default = settings().await["groupings"][0].clone();
    assert_eq!(default["window_hours"], 24);

    let of_ip = grouping(ip.clone(), 1000);
    assert_eq!(page.post("/api/groupings", of_ip.clone()).await.0, 204);
    assert_eq!(settings().await["groupings"], json!([default, of_ip]));
    let (status, refused) = page
        .post("/api/groupings", grouping(everything, 1001))
        .await;
    assert_eq!(status, 400, "{refused}");
    assert_eq!(page.post("/api/groupings/reset", ip).await.0, 204);
    assert_eq!(settings().await["groupings"], json!([default]));

    let gateway = json!({ "type": "ip", "value": "203.0.113.1" });
    for (is_common, expected) in [(true, json!([gateway])), (false, json!([]))] {
        let marked = json!({ "entity": gateway, "is_common": is_common });
        assert_eq!(page.post("/api/common-entities", marked).await.0, 204);
        let common = settings().await["common_entities"].clone();
        let entities = common.as_array().unwrap().iter();
        assert_eq!(
            entities.map(|it| it["entity"].clone()).collect::<Value>(),
            expected
        );
    }

    let changes = settings().await["changes"].clone();
    assert_eq!(changes.as_array().unwrap().len(), changes_before + 4);
    assert_eq!(changes[3]["new_value"], of_ip);
    assert_eq!(changes[2]["old_value"], of_ip);
    assert_eq!(changes[2]["new_value"], Value::Null);
    assert_eq!(changes[2]["changed_by"], PERSON);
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
        ("syslog", "IT'S", 1),
        ("cloudtrail", "", 0),
        ("", "' OR 1=1", 0),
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
    let steps: [(_, _, _, Option<&str>); 5] = [
        (20, "signin.amazonaws.com", "ConsoleLogin", Some("Failed")),
        (16, "signin.amazonaws.com", "ConsoleLogin", Some("Failed")),
        (
            11,
            "iam.amazonaws.com",
            "GetAccountAuthorizationDetails",
            None,
        ),
        (6, "iam.amazonaws.com", "CreateAccessKey", None),
        (2, "iam.amazonaws.com", "CreateAccessKey", None),
    ];
    let look = async |told: u64| {
        let answer = page.post("/api/slow-attacks/look", json!({})).await;
        assert_eq!(answer.1, json!({ "told": told, "failed": 0 }));
    };
    for (number, (days_ago, service, operation, error)) in steps.into_iter().enumerate() {
        look(0).await;
        let time = Timestamp::from_unix_ms(now - days_ago * 24 * 60 * 60 * 1000).unwrap();
        let record = json!({
            "eventTime": time, "eventSource": service, "eventName": operation,
            "eventID": number.to_string(), "errorCode": error,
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
    for (number, (time, cost)) in [("12:00", 5), ("12:59", 6), ("13:00", 100)]
        .iter()
        .enumerate()
    {
        let entry = json!({
            "schema_version": 1, "trace_id": "0".repeat(32), "cost_id": number.to_string(),
            "request_id": "r", "stage": "store", "spent_at": format!("2026-01-20T{time}:00.000Z"),
            "cost_microusd": cost,
        });
        let rows = &page.pipeline.queues.cost_rows;
        rows.send(&entry.to_string()).await.unwrap();
    }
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
    let spending = stored.spending(&window, &trace_id).await.unwrap();
    let expected = LogSpending {
        cost_microusd: 11,
        logs: 2,
    };
    assert_eq!(spending, expected);
}

/// With the real index and the finished program V14.
#[tokio::test]
async fn a_search_about_one_host_skips_files_and_misses_nothing() {
    let page = Page::new().await;
    let search = async |host: &str| {
        let search =
            json!({ "text": "", "value": host, "value_type": "hostname", "window": all_time() });
        let found = page.post("/api/events/search", search).await.1;
        let read_all = found["read_bytes"] == found["all_bytes"];
        (found["rows"].as_array().unwrap().len(), read_all)
    };
    for host in ["web-1", "web-2", "web-1"] {
        let log = format!("<13>1 2026-01-15T10:00:00Z {host} app - - - text of {host}");
        page.send(log.into()).await;
        page.finish().await;
    }
    assert_eq!(search("WEB-1").await, (2, true));
    assert_eq!(page.pipeline.plan_tidying().await.unwrap().indexed, 3);
    page.finish().await;
    assert_eq!(search("WEB-1").await, (2, false));
    assert_eq!(search("web").await, (0, false));
    assert_eq!(search("").await, (3, true));

    page.send(b"<13>1 2026-01-15T10:00:00Z web-1 app - - - not in the index".into())
        .await;
    page.finish().await;
    assert_eq!(search("web-1").await, (3, false));
}

/// A founder is in the logs of every day, but people ask about one of them.
#[tokio::test]
async fn a_value_can_be_found_in_a_range_of_time_and_page_by_page() {
    let page = Page::new().await;
    let logs = |day: u32, logs: usize| {
        let of_host =
            |second| format!("<13>1 2026-01-{day}T10:{second:02}:00Z web-1 app - - - x{second}");
        (0..logs).map(of_host).collect::<Vec<_>>().join("\n")
    };
    for (day, count) in [(15, 60), (16, 50), (17, 2)] {
        page.send(logs(day, count).into()).await;
        page.finish().await;
    }
    let find = async |value: &str, value_type: Value, days: [&str; 2], after: Value| {
        let window = json!({
            "start": format!("2026-01-{}T00:00:00.000Z", days[0]),
            "end": format!("2026-01-{}T00:00:00.000Z", days[1]),
        });
        let search = json!({
            "text": "", "value": value, "value_type": value_type, "window": window, "after": after,
        });
        page.post("/api/events/search", search).await
    };
    let (_, one_day) = find("web-1", Value::Null, ["17", "18"], Value::Null).await;
    assert_eq!(one_day["rows"].as_array().unwrap().len(), 2, "{one_day}");
    assert_eq!(one_day["has_more"], false);
    assert!(one_day["read_bytes"].as_u64() < one_day["all_bytes"].as_u64());

    let mut found = Vec::new();
    let mut after = Value::Null;
    for expected in [100, 10] {
        let (_, part) = find("web-1", json!("hostname"), ["15", "17"], after).await;
        let rows = part["rows"].as_array().unwrap();
        assert_eq!(
            (rows.len(), &part["has_more"]),
            (expected, &json!(expected == 100))
        );
        let last = rows.last().unwrap();
        after = json!({ "event_time": last[0], "event_id": last[6] });
        found.extend(rows.iter().map(|row| row[6].to_string()));
    }
    let different: BTreeSet<_> = found.iter().collect();
    assert_eq!(different.len(), 110);

    let (status, refused) = find("web-1", json!("ip"), ["15", "18"], Value::Null).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{refused}");

    let value = json!({ "value": "WEB-1", "value_type": null });
    let (_, days) = page.post("/api/events/days", value).await;
    let counts: Vec<&Value> = days["rows"]
        .as_array()
        .unwrap()
        .iter()
        .map(|day| &day[2])
        .collect();
    assert_eq!(counts, [2, 50, 60]);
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
    let one_day = keep_for_a_day();
    let (_, kept) = page.post("/api/raw-ttl", one_day.clone()).await;
    assert_eq!(kept["deleted"], 0);

    let log = json!({
        "source_id": "syslog", "path": path, "record_index": 0,
        "promotion_seq": seen["promotion_seq"],
    });
    let (status, _) = page.post("/api/given-up-logs", log.clone()).await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    assert_eq!(details().await["records"][0]["state"], "discarded");
    let settings = page.get("/api/settings").await;
    assert_eq!(settings["changes"][0]["setting"], "given_up_log");
    assert_eq!(settings["changes"][0]["changed_by"], PERSON);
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
    page.finish().await;
    assert_eq!(event_files().await, 1);
    assert_eq!(page.find_events("", "").await.len(), 10);

    // The committer must notice that the table changed, and the replay must find rows in the merged file.
    send(10).await;
    let replay = json!({ "days": 1 });
    let (_, replayed) = page.post("/api/parsers/syslog/replay", replay).await;
    assert_eq!(replayed["raw_files"], 11);
    let merging = async {
        for _ in 0..5 {
            page.pipeline.plan_tidying().await.unwrap();
            page.pipeline.run_once(Stage::TidyWorker).await.unwrap();
            page.pipeline
                .run_once(Stage::TidyCommitter(FIRST_PART))
                .await
                .unwrap();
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
async fn an_imported_machine_is_heard_when_its_logs_arrive() {
    let page = Page::new().await;
    let list = |machines: &str| json!({ "source_id": "syslog", "silent_after_minutes": 60, "machines": machines });
    let answer = page.post("/api/watch/import", list("WEB-1\nweb-2\n")).await;
    assert_eq!(answer.0, StatusCode::OK, "{}", answer.1);
    let refused = page
        .post("/api/watch/import", list("web-3\nweb-4,Berlin"))
        .await;
    assert_eq!(refused.0, StatusCode::BAD_REQUEST);

    page.send(b"<13>1 2020-01-15T10:00:00Z Web-1 app - - - x".into())
        .await;
    page.finish().await;
    let mut senders: Vec<ExpectedSender> = detect::watched_senders(&*page.pipeline.kv)
        .await
        .unwrap()
        .into_iter()
        .map(|it| it.sender)
        .collect();
    assert_eq!(senders.len(), 2);
    senders.push(ExpectedSender {
        entity: None,
        ..senders[0].clone()
    });
    let arrivals = last_arrivals(&*page.pipeline.kv, &senders).await.unwrap();
    // Not the time in the log, which says 2020.
    assert!(arrivals[0].as_ref().unwrap().as_str() > "2026");
    assert_eq!(arrivals[1], None);
    assert_eq!(arrivals[2], arrivals[0]);
}

/// A newer parser can find another time in a log. Then the older copy must not count, although its time fits.
#[tokio::test]
async fn an_older_copy_of_an_event_is_in_no_window() {
    let page = Page::new().await;
    let golden = include_str!("../../../../contracts/fixtures/golden/syslog/events.json");
    let [first, second, ..] = &serde_json::from_str::<Vec<Event>>(golden).unwrap()[..] else {
        panic!("there are more events");
    };
    let copy = |event: &Event, raw_object_id: &str, promotion_seq: u64, hour: u32| {
        let mut copy = event.clone();
        copy.raw_object_id = raw_object_id.parse().unwrap();
        copy.promotion_seq = promotion_seq;
        copy.event_time = format!("2026-01-15T{hour}:30:00.000Z").parse().unwrap();
        copy
    };
    let old = [copy(first, "old", 1, 10), copy(second, "old", 1, 10)];
    page.store_events("old", &old).await;
    page.store_events("new", &[copy(first, "new", 2, 12)]).await;

    let stored = QueriedEvents {
        engine: page.pipeline.query_engine.clone(),
        max_cost: Microusd::from(0),
    };
    let trace_id = "0".repeat(32).parse().unwrap();
    let source_id = "syslog".parse().unwrap();
    for (hour, expected) in [(10, vec![second]), (11, vec![]), (12, vec![first])] {
        let window = TimeWindow {
            start: format!("2026-01-15T{hour}:00:00.000Z").parse().unwrap(),
            end: format!("2026-01-15T{}:00:00.000Z", hour + 1)
                .parse()
                .unwrap(),
        };
        let found = stored
            .in_window(&source_id, &window, &trace_id)
            .await
            .unwrap();
        let found: Vec<_> = found.iter().map(|event| &event.event_id).collect();
        let expected: Vec<_> = expected.iter().map(|event| &event.event_id).collect();
        assert_eq!(found, expected, "at {hour}");
    }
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
async fn at_the_limit_logs_are_only_stored_until_somebody_raises_it() {
    let page = Page::new().await;
    let set_limit = async |enabled: bool, dollars: u64| {
        let limit = json!({
            "schema_version": 1, "enabled": enabled, "daily_limit_microusd": dollars * 1_000_000,
        });
        let answer = page.post("/api/spending-limit", limit).await;
        assert_eq!(answer.0, StatusCode::NO_CONTENT);
    };
    let pay = async |dollars: u64| {
        let cost = json!({
            "stage": "investigate", "source_id": null, "cost_microusd": dollars * 1_000_000,
        });
        page.post("/api/costs", cost).await;
        page.finish().await;
    };
    set_limit(false, 5).await;
    pay(6).await;
    let overview = page.get("/api/overview").await;
    assert_eq!(overview["spending_limit"]["is_reached"], false);
    assert_eq!(overview["alert_count"], 0);

    set_limit(true, 7).await;
    pay(2).await;
    page.send(b"no log".to_vec()).await;
    page.finish().await;
    let overview = page.get("/api/overview").await;
    assert_eq!(overview["spending_limit"]["is_reached"], true);
    assert_eq!(overview["alerts"][0]["alert"]["kind"], "spending_limit");
    assert_eq!(overview["alerts"][0]["told"], json!(["This page"]));
    assert_eq!(overview["raw_files"].as_array().unwrap().len(), 1);
    assert_eq!(overview["queues"]["parse"]["succeeded"], 0);

    set_limit(true, 9).await;
    page.finish().await;
    let overview = page.get("/api/overview").await;
    assert_eq!(overview["spending_limit"]["is_reached"], false);
    assert_eq!(overview["queues"]["parse"]["succeeded"], 1);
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
        page.query(&format!("SELECT {columns} FROM {name}")).await;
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
        let request = page
            .person
            .ask(Request::get(path))
            .body(Body::empty())
            .unwrap();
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
    assert_eq!(promoted["promotion_seq"], FIRST_VERSION + 1, "{promoted}");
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
        .post(
            "/api/parsers/syslog/roll-back",
            json!({ "to": FIRST_VERSION }),
        )
        .await;
    assert_eq!(back["promotion_seq"], FIRST_VERSION + 2);
    let parsers = page.get("/api/parsers/syslog").await;
    assert_eq!(parsers["versions"][0]["restores"], FIRST_VERSION);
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

    page.accept_parsers_from("medium").await;
    page.assign("parser_review", "pretend-reviewer").await;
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

#[tokio::test]
async fn a_repaired_parser_waits_until_a_person_accepts_it() {
    let page = Page::new().await;
    page.accept_parsers_from("high").await;
    page.assign("parser_review", "pretend-reviewer").await;
    page.assign_pretend_model_to("parser_repair").await;
    page.send(b"NEW FORMAT: <b>hello</b>".to_vec()).await;
    page.finish().await;

    let parsers = page.get("/api/parsers/syslog").await;
    assert_eq!(parsers["versions"][0]["promotion_seq"], FIRST_VERSION);
    assert_eq!(parsers["unread"]["waits_for"], "person");
    let proposal = &parsers["proposals"][0];
    assert_eq!(proposal["review"]["confidence"], "medium", "{parsers}");
    let fingerprint = proposal["fingerprint"].as_str().unwrap();
    let path = format!("/api/parsers/syslog/proposals/{fingerprint}/accept");
    let (status, report) = page.post(&path, Value::Null).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(report["promotion_seq"], FIRST_VERSION + 1);
    let parsers = page.get("/api/parsers/syslog").await;
    assert_eq!(parsers["proposals"], json!([]));
    assert_eq!(parsers["unread"]["waits_for"], "replay");
    let (status, _) = page.post(&path, Value::Null).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

/// Its messages could be lost by a stage that does not understand them.
#[tokio::test]
async fn data_of_another_version_is_refused() {
    let folder = TempDir::new().unwrap();
    std::fs::write(folder.path().join("local.db"), "").unwrap();
    let settings = PipelineSettings {
        data: folder.path().to_owned(),
        page: PageAddress::new("http://127.0.0.1:4600").unwrap(),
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

/// Nobody has ever turned off CloudTrail here, so only its tests can show that the rule works.
#[tokio::test]
async fn a_rule_is_tested_with_events_that_never_happened() {
    let page = Page::new().await;
    let sigma = |action: &str| {
        format!(
            "title: CloudTrail is off\nid: trail-off\nlevel: high\nlogsource: {{ product: aws, service: cloudtrail }}\n\
             detection:\n  s: {{ eventName: {action} }}\n  refused: {{ errorCode|exists: true }}\n  \
             condition: s and not refused\n"
        )
    };
    let log = |error: Value| {
        json!({ "Records": [{
            "eventVersion": "1.11", "eventTime": "2026-01-15T10:00:00Z", "eventSource": "cloudtrail.amazonaws.com",
            "eventName": "StopLogging", "errorCode": error, "awsRegion": "us-east-1",
            "userIdentity": { "type": "IAMUser", "userName": "alice" },
        }] })
        .to_string()
    };
    let fields = async |log: String| {
        let pasted = json!({ "sigma": sigma("StopLogging"), "log": log });
        page.post("/api/rules/events", pasted).await
    };
    let test = async |about: &str, error: Value| {
        let (status, events) = fields(log(error)).await;
        assert_eq!(status, StatusCode::OK, "{events}");
        assert_eq!(events[0]["api"]["operation"], "StopLogging");
        json!({ "about": about, "events": [{ "fields": events[0], "times": 1 }] })
    };
    let (status, unreadable) = fields("no JSON".to_owned()).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{unreadable}");
    let tests = json!({
        "finds": [test("It is turned off", Value::Null).await],
        "ignores": [test("AWS refuses", json!("AccessDenied")).await],
    });
    let outcomes = |results: &Value| {
        let results = results.as_array().unwrap().iter();
        let kinds = results.map(|it| it["outcome"]["kind"].as_str().unwrap().to_owned());
        kinds.collect::<Vec<_>>()
    };

    let misspelled = json!({ "sigma": sigma("StopLoging"), "tests": tests });
    let (status, results) = page.post("/api/rules/test", misspelled.clone()).await;
    assert_eq!(status, StatusCode::OK, "{results}");
    assert_eq!(outcomes(&results), ["wrong", "passed"]);
    let (status, refused) = page.post("/api/rules", misspelled).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let refused = refused["error"].as_str().unwrap();
    assert!(refused.contains("fails 1 of its 2 tests"), "{refused}");

    let right = json!({ "sigma": sigma("StopLogging"), "tests": tests });
    let (status, saved) = page.post("/api/rules", right).await;
    assert_eq!(status, StatusCode::OK, "{saved}");
    let rules = page.get("/api/rules").await;
    let own = rules.as_array().unwrap().last().unwrap();
    assert_eq!(own["tests"], tests);
    for rule_id in ["sigma_trail-off", "aws_cloudtrail_stopped"] {
        let path = format!("/api/rules/{rule_id}/test");
        let (status, results) = page.post(&path, Value::Null).await;
        assert_eq!(status, StatusCode::OK, "{results}");
        assert!(
            outcomes(&results).iter().all(|it| it == "passed"),
            "{results}"
        );
        assert!(results.as_array().unwrap().len() >= 2);
    }
    let (status, _) = page.post("/api/rules/nobody/test", Value::Null).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(page.get("/api/overview").await["signals"], json!([]));
}

/// The draft is only a proposal: the person saves it with the same request as a rule of their own.
#[tokio::test]
async fn ai_writes_a_rule_and_a_person_saves_it() {
    let page = Page::new().await;
    let wish = |source: &str| json!({ "source_id": source, "wish": "Tell me when somebody changes who may use a bucket" });
    let (status, refused) = page.post("/api/rules/write", wish("cloudtrail")).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{refused}");
    assert!(refused["error"].as_str().unwrap().contains("Assign one"));

    page.assign_pretend_model_to("rule_writing").await;
    let (status, answer) = page.post("/api/rules/write", wish("cloudtrail")).await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    let draft = &answer["draft"];
    assert_eq!(draft["kind"], "rule", "{answer}");
    let own_rules = async || {
        let rules = page.get("/api/rules").await;
        let rules = rules.as_array().unwrap().iter();
        rules.filter(|it| it["sigma"] != Value::Null).count()
    };
    assert_eq!(own_rules().await, 0);

    let (status, _) = page
        .post(
            "/api/rules",
            json!({ "sigma": draft["sigma"], "tests": draft["tests"] }),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(own_rules().await, 1);
    let log = json!({ "Records": [{
        "eventVersion": "1.11", "eventTime": SystemClock.now(), "eventSource": "s3.amazonaws.com",
        "eventName": "PutBucketPolicy", "awsRegion": "us-east-1",
        "userIdentity": { "type": "IAMUser", "userName": "alice" },
    }] });
    page.send_to("cloudtrail", log.to_string().into()).await;
    page.finish().await;
    let overview = page.get("/api/overview").await;
    assert_eq!(
        overview["signals"][0]["rule_id"],
        "sigma_pretend-bucket-policy"
    );
}

/// The pretend model reads no web page, so the page must call its log a guess.
#[tokio::test]
async fn a_person_looks_up_fields_and_finds_an_example_log() {
    let page = Page::new().await;
    let types = page.get("/api/log-types").await;
    let titles = types.as_array().unwrap().iter();
    let titles: Vec<_> = titles.map(|it| it["title"].as_str().unwrap()).collect();
    assert!(titles.contains(&"AWS CloudTrail") && titles.contains(&"Google Workspace"));
    let fields = page.get("/api/log-types/cloudtrail").await;
    let fields = fields["fields"].as_array().unwrap().iter();
    assert!(fields.clone().any(|it| it["name"] == "eventName"));

    let wish = json!({ "source_id": "cloudtrail", "wish": "A user gets a new key" });
    let (status, refused) = page.post("/api/log-types/example", wish.clone()).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{refused}");
    page.assign_pretend_model_to("log_examples").await;
    let (status, answer) = page.post("/api/log-types/example", wish).await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    let found = &answer["found"];
    assert_eq!(found["kind"], "example", "{answer}");
    assert_eq!(found["evidence"]["trust"], "guess");
    assert_eq!(found["events"][0]["api"]["operation"], "CreateAccessKey");
}

#[tokio::test]
async fn no_model_helps_at_the_spending_limit() {
    let page = Page::new().await;
    page.assign_pretend_model_to("rule_writing").await;
    let limit = json!({ "schema_version": 1, "enabled": true, "daily_limit_microusd": 1 });
    let (status, answer) = page.post("/api/spending-limit", limit).await;
    assert!(status.is_success(), "{answer}");
    let cost = json!({ "stage": "parse", "source_id": "cloudtrail", "cost_microusd": 5 });
    let (status, answer) = page.post("/api/costs", cost).await;
    assert!(status.is_success(), "{answer}");
    page.finish().await;
    let wish = json!({ "source_id": "cloudtrail", "wish": "Find something" });
    for path in ["/api/rules/write", "/api/log-types/example"] {
        let (status, refused) = page.post(path, wish.clone()).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{refused}");
        let refused = refused["error"].as_str().unwrap();
        assert!(refused.contains("spending limit"), "{refused}");
    }
}

/// Each route in the source, with something in the place of its variables. So a new one cannot be forgotten here.
fn routes(source: &str) -> Vec<String> {
    let after_route = source.split(".route(").skip(1);
    let paths = after_route.filter_map(|it| it.trim_start().strip_prefix('"')?.split('"').next());
    let filled = paths.map(|path| {
        let parts = path.split('/').map(|part| match part.starts_with('{') {
            true => "syslog",
            false => part,
        });
        parts.collect::<Vec<_>>().join("/")
    });
    filled.collect()
}

#[tokio::test]
async fn only_the_sign_in_and_the_intake_answer_without_a_session() {
    let page = Page::new().await;
    let mut own = routes(include_str!("../src/http.rs"));
    own.extend(routes(include_str!("../src/http/ingestion.rs")));
    own.push("/api/no-such-route".to_owned());
    let mut of_sign_in = routes(include_str!(
        "../../../../console/crates/sign-in/src/http.rs"
    ));
    of_sign_in.extend(routes(include_str!(
        "../../../../console/crates/sign-in/src/scim.rs"
    )));
    assert!(
        own.len() > 50 && of_sign_in.len() > 10,
        "{own:?} {of_sign_in:?}"
    );
    for path in own.iter().chain(&of_sign_in) {
        for method in [Method::GET, Method::POST] {
            let request = Request::builder().method(&method).uri(path);
            let request = request.header("origin", "http://127.0.0.1:4600");
            let request = request.header("content-type", "application/json");
            let (status, answer) = page.call(request.body("{}".into()).unwrap()).await;
            // A provider can know which methods SCIM has.
            let is_refused = status == StatusCode::UNAUTHORIZED
                || (path.starts_with("/scim/") && status == StatusCode::METHOD_NOT_ALLOWED);
            let is_sign_in = path.starts_with("/sign-in");
            assert_eq!(
                is_refused, !is_sign_in,
                "{method} {path}: {status} {answer}"
            );
        }
    }
}

/// Every route that changes something is for admins, unless it is in this list.
#[tokio::test]
async fn an_analyst_can_only_look_and_judge() {
    let for_analysts = [
        "/api/cases/syslog/verdict",
        "/api/events/search",
        "/api/events/days",
        "/api/raw-ttl/preview",
        "/api/rules/try",
        "/api/rules/events",
        "/api/rules/test",
        "/api/rules/syslog/test",
        "/api/parsers/syslog/check",
    ];
    let page = Page::new().await;
    let analyst = SignedIn::as_analyst(&page.pipeline.sign_in, PERSON, "sam").await;
    let mut own = routes(include_str!("../src/http.rs"));
    own.extend(routes(include_str!("../src/http/ingestion.rs")));
    for path in own {
        let request = analyst.ask(Request::post(&path));
        let request = request.header("content-type", "application/json");
        let (status, answer) = page.call(request.body("{}".into()).unwrap()).await;
        let is_refused = status == StatusCode::FORBIDDEN;
        let is_open = for_analysts.contains(&&*path);
        assert_eq!(is_refused, !is_open, "{path}: {status} {answer}");
    }
    for (path, expected) in [
        ("/api/overview", StatusCode::OK),
        ("/api/settings", StatusCode::OK),
        ("/api/accounts", StatusCode::FORBIDDEN),
        ("/api/sign-in-providers", StatusCode::FORBIDDEN),
        ("/operator", StatusCode::FORBIDDEN),
        ("/api/alarms", StatusCode::FORBIDDEN),
        ("/api/test-log", StatusCode::FORBIDDEN),
    ] {
        let request = analyst.ask(Request::get(path));
        let (status, _) = page.call(request.body(Body::empty()).unwrap()).await;
        assert_eq!(status, expected, "{path}");
    }
}

#[tokio::test]
async fn a_stranger_cannot_show_alerts_on_the_page() {
    let page = Page::new().await;
    let request = Request::post("/api/received-alerts")
        .header("content-type", "application/json")
        .header("authorization", "Bearer guess");
    let (status, _) = page.call(request.body("{}".into()).unwrap()).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let overview = page.get("/api/overview").await;
    assert_eq!(overview["received_alerts"], json!([]));
}

#[tokio::test]
async fn the_history_names_who_changed_a_rule_and_who_promoted_a_parser() {
    let page = Page::new().await;
    let path = "/api/rules/aws_cloudtrail_stopped/on";
    let (status, answer) = page.post(path, json!(false)).await;
    assert_eq!(status, StatusCode::NO_CONTENT, "{answer}");
    let settings = page.get("/api/settings").await;
    let change = &settings["changes"][0];
    assert_eq!(change["setting"], "detection_rule");
    assert_eq!(change["changed_by"], PERSON);

    let (status, answer) = page
        .post("/api/parsers/syslog/roll-back", json!({ "to": 1 }))
        .await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    let parsers = page.get("/api/parsers/syslog").await;
    assert_eq!(parsers["versions"][0]["promoted_by"], PERSON);
}

impl Page {
    /// All of them, also those that somebody could still take back at first.
    async fn send_own_logs(&self) {
        let kv = &*self.pipeline.kv;
        let sent = async {
            while !all_records::<OwnLog>(kv, UNSENT_LOGS)
                .await
                .unwrap()
                .is_empty()
            {
                tokio::time::sleep(Duration::from_millis(200)).await;
                self.pipeline.send_own_logs().await.unwrap();
            }
        };
        let limit = Duration::from_secs(30);
        tokio::time::timeout(limit, sent).await.unwrap();
        self.finish().await;
    }
}

#[tokio::test]
async fn what_a_person_changes_can_be_searched() {
    let page = Page::new().await;
    page.accept_parsers_from("high").await;
    page.send_own_logs().await;
    let found = page.find_events("mekashi_audit", "parser_acceptance").await;
    assert_eq!(found.len(), 1, "{found:?}");
    let text = json!(found).to_string();
    assert!(text.contains("alex: create parser_acceptance"), "{text}");
    let entries = page.find_events("mekashi_audit", "signed in").await;
    assert!(!entries.is_empty());
    assert_eq!(page.get("/api/overview").await["signal_count"], 0);
}

/// Those who use the system cannot repair it, and those who run it must not see the logs of a customer.
#[tokio::test]
async fn an_alarm_is_only_for_operators_and_quotes_no_log() {
    let page = Page::new().await;
    let listener = AlarmListener {
        heard: page.alarms.clone(),
        clock: Arc::new(SystemClock),
    };
    let _guard = tracing_subscriber::registry().with(listener).set_default();
    let unreadable = json!({ "schema_version": "a password" }).to_string();
    let verdicts = &page.pipeline.queues.verdicts;
    verdicts.send(&unreadable).await.unwrap();
    page.finish().await;

    let alarms = page.get("/api/alarms").await;
    assert_eq!(alarms.as_array().unwrap().len(), 1, "{alarms}");
    assert_eq!(alarms[0]["component"], "score");
    assert_eq!(
        alarms[0]["fields"]["message"],
        "alarm: a verdict cannot be read"
    );
    assert!(!alarms.to_string().contains("a password"), "{alarms}");

    page.send_own_logs().await;
    let overview = page.get("/api/overview").await;
    assert_eq!(overview["signal_count"], 0);
    assert_eq!(overview["alert_count"], 0);
    assert!(
        page.find_events("", "a verdict cannot be read")
            .await
            .is_empty()
    );
}

/// Only operators see what comes of it.
#[tokio::test]
async fn a_test_log_goes_all_the_way_and_no_user_sees_it() {
    let page = Page::new().await;
    let tester = page.pipeline.tester(page.serve().await);
    let idle = tester.test().await.unwrap();
    assert!(idle.is_entrance_open && idle.delay_seconds.is_none());
    page.finish().await;
    let raw_files = async || page.pipeline.queues.announced.counts().await.unwrap();
    assert_eq!(raw_files().await.succeeded, 0, "nobody sends, so all rest");

    page.send(SMALL.into()).await;
    assert_eq!(tester.test().await.unwrap().delay_seconds, None);
    assert!(page.get("/api/test-log").await["state"]["waiting_since"].is_string());
    page.finish().await;
    assert_eq!(raw_files().await.succeeded, 2);
    assert!(tester.test().await.unwrap().delay_seconds.is_some());
    let state = &page.get("/api/test-log").await["state"];
    assert!(state["last_trip"]["total_ms"].is_i64(), "{state}");
    assert!(state["last_trip"]["bundling_ms"].is_i64(), "{state}");
    page.finish().await;

    let overview = page.get("/api/overview").await;
    for list in ["requests", "raw_files", "totals"] {
        assert_eq!(overview[list].as_array().unwrap().len(), 1, "{list}");
    }
    assert_eq!(overview["event_count"], 1);
    let settings = page.get("/api/settings").await;
    let seen = [
        overview.to_string(),
        settings.to_string(),
        format!(
            "{:?}",
            page.query("SELECT source_id FROM events_current").await
        ),
        format!(
            "{:?}",
            page.query("SELECT source_id FROM stage_stats").await
        ),
    ];
    for seen in seen {
        assert!(!seen.contains("mekashi_test"), "{seen}");
    }
}

#[tokio::test]
async fn the_page_says_until_when_all_logs_have_arrived() {
    let page = Page::new().await;
    page.send(SMALL.into()).await;
    let until = async || page.get("/api/overview").await["known_until"].clone();
    let waiting = until().await;
    assert_eq!(waiting["syslog"], "1970-01-01T00:00:00.000Z");
    assert!(*waiting["cloudtrail"].as_str().unwrap() > *"2026");
    page.finish().await;
    assert!(*until().await["syslog"].as_str().unwrap() > *"2026");
}
