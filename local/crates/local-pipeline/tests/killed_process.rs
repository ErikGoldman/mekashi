//! Kills the real programs while senders use them: sometimes all of them, and sometimes only the
//! programs that they start. Nothing that was accepted may be lost (invariant I1), and every record must end in
//! a table, as an event or a failure. All records are syslog, so those that go to the CloudTrail
//! source fail.
//!
//! `chaos.rs` finds more, because it chooses where a process stops. This test shows that the real
//! queue, tables and processes behave like the ones there.

use std::collections::{HashMap, HashSet};
use std::fs;
use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use decision_programs::built_programs;
use local_pipeline::{
    HeardAlarms, Inspector, LOCAL_CREDENTIAL, LocalPipeline, PipelineSettings, model_providers,
    router,
};
use pipeline::{Stage, parser_sandbox};
use serde_json::{Value, json};
use siem_contracts::interfaces::{Kv, QueryEngine};
use siem_contracts::{QueryStatus, RawObjectRef, RawObjectStatus, kv_keys};
use sign_in::PageAddress;
use tokio::net::TcpListener;

const KILLS: u64 = 8;
const SENDERS: usize = 6;
const LARGE_BODY_BYTES: usize = 200_000;
/// Between two requests of a sender.
const PAUSE: Duration = Duration::from_millis(20);
/// By raw object, because one result cannot have a row for every record.
const IN_TABLES: &str = "SELECT raw_object_id, list(DISTINCT record_id)
    FROM (SELECT raw_object_id, record_id FROM events_current
        UNION ALL SELECT raw_object_id, record_id FROM parse_failures)
    GROUP BY raw_object_id";

fn storage_worker() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../../.venv/bin/storage-worker")
}

struct Program {
    process: Child,
    address: String,
}

impl Program {
    fn start(data: &Path) -> Self {
        let mut process = Command::new(env!("CARGO_BIN_EXE_local-pipeline"))
            .args([
                "--port",
                "0",
                "--batch-interval-ms",
                "5",
                "--storage-worker",
            ])
            .arg(storage_worker())
            .arg("--programs")
            .arg(built_programs())
            .arg("--data")
            .arg(data)
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let mut line = String::new();
        BufReader::new(process.stdout.take().unwrap())
            .read_line(&mut line)
            .unwrap();
        let address = line
            .trim()
            .strip_prefix("listening on ")
            .expect("the program starts")
            .to_owned();
        Self { process, address }
    }

    /// The storage worker and the proved programs. New ones start when they are needed.
    fn kill_children(&self) {
        let tasks = format!("/proc/{}/task", self.process.id());
        for task in fs::read_dir(tasks).unwrap() {
            let children = fs::read_to_string(task.unwrap().path().join("children"));
            for child in children.unwrap_or_default().split_whitespace() {
                Command::new("kill").args(["-9", child]).status().unwrap();
            }
        }
    }

    /// SIGKILL, so the program cannot clean up.
    fn kill(mut self) {
        self.process.kill().unwrap();
        self.process.wait().unwrap();
    }
}

/// Sends until the program is gone. Returns the bodies that were acknowledged, by record ID.
fn send_until_killed(address: &str, next: &AtomicU64) -> HashMap<String, Vec<u8>> {
    let mut acknowledged = HashMap::new();
    loop {
        let number = next.fetch_add(1, Ordering::Relaxed);
        let source = ["syslog", "cloudtrail"][number as usize % 2];
        let mut body =
            format!("<13>1 2026-01-15T10:00:00Z host app - - - log {number} ").into_bytes();
        if number.is_multiple_of(5) {
            body.resize(LARGE_BODY_BYTES, b'x');
        }
        let sent = ureq::post(format!("{address}/v1/logs/{source}"))
            .header("authorization", format!("Bearer {LOCAL_CREDENTIAL}"))
            .send(&body[..])
            .and_then(|mut response| response.body_mut().read_to_string());
        let Ok(answer) = sent else {
            return acknowledged;
        };
        let answer: serde_json::Value = serde_json::from_str(&answer).unwrap();
        acknowledged.insert(answer["record_id"].as_str().unwrap().to_owned(), body);
        thread::sleep(PAUSE);
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn nothing_accepted_is_lost_when_the_program_is_killed() {
    let folder = tempfile::tempdir().unwrap();
    let next = AtomicU64::new(0);
    let mut acknowledged = HashMap::new();
    for kill in 0..KILLS {
        let program = Program::start(folder.path());
        let address = program.address.clone();
        thread::scope(|scope| {
            let senders: Vec<_> = (0..SENDERS)
                .map(|_| scope.spawn(|| send_until_killed(&address, &next)))
                .collect();
            // Long enough for some commits: the first answers take about a second.
            thread::sleep(Duration::from_millis(900 + 210 * (kill % 7)));
            if kill % 2 == 0 {
                program.kill_children();
                thread::sleep(Duration::from_millis(1_300));
            }
            program.kill();
            for sender in senders {
                acknowledged.extend(sender.join().unwrap());
            }
        });
    }
    assert!(acknowledged.len() > 100, "only {}", acknowledged.len());

    let settings = PipelineSettings {
        data: folder.path().to_owned(),
        page: PageAddress::new("http://127.0.0.1:4600").unwrap(),
        batch_interval: Duration::ZERO,
        wait_for_more: Duration::ZERO,
        storage_worker: storage_worker(),
        programs: built_programs(),
        parser_sandbox: parser_sandbox(env!("CARGO_BIN_EXE_local-pipeline").into()),
        model_providers: model_providers(),
    };
    let pipeline = Arc::new(LocalPipeline::open(settings).await.unwrap());
    serve_page(&pipeline).await;
    finish(&pipeline).await;
    let counts = "SELECT count(*), count(DISTINCT event_id) FROM events_current";
    let counts = query(&pipeline, counts).await;
    assert_eq!(counts[0][0], counts[0][1], "an event is there twice");
    let copies = "SELECT count(*) FROM (SELECT 1 FROM stage_stats
                  GROUP BY stage, source_id, stat_id HAVING count(*) > 1)";
    assert_eq!(query(&pipeline, copies).await, [[json!(0)]]);

    let in_tables: HashSet<String> = query(&pipeline, IN_TABLES)
        .await
        .into_iter()
        .flat_map(|mut row| serde_json::from_value::<Vec<String>>(row.remove(1)).unwrap())
        .collect();
    let inspector = Inspector::new(pipeline.clone());
    // A record can be in two raw objects, and queries then show only one of its events.
    for reference in raw_objects(&pipeline).await {
        for record in inspector.read(&reference).await.unwrap().records {
            let record_id = record.envelope_header().unwrap().record_id.to_string();
            assert!(in_tables.contains(&record_id), "{record_id} is in no table");
            if let Some(body) = acknowledged.remove(&record_id) {
                assert!(record.body == body, "{record_id} changed");
            }
        }
    }
    assert!(acknowledged.is_empty(), "lost {:?}", acknowledged.keys());
}

/// Alerts go to the page, and the one of the killed program is gone.
async fn serve_page(pipeline: &Arc<LocalPipeline>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    pipeline.show_alerts_at(address).await.unwrap();
    let router = router(pipeline.clone(), HeardAlarms::default());
    tokio::spawn(async move { axum::serve(listener, router).await });
}

/// Waits also for the messages whose next try is some seconds away.
async fn finish(pipeline: &LocalPipeline) {
    let deadline = Instant::now() + Duration::from_secs(120);
    loop {
        pipeline.step().await.unwrap();
        let mut unfinished = 0;
        for stage in Stage::all() {
            let queue = stage.input(&pipeline.queues);
            let counts = queue.counts().await.unwrap();
            assert_eq!(counts.dead_letter, 0, "{}", queue.name);
            unfinished += counts.waiting + counts.in_progress;
        }
        if unfinished == 0 {
            return;
        }
        assert!(Instant::now() < deadline, "{unfinished} are not finished");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

async fn query(pipeline: &LocalPipeline, sql: &str) -> Vec<Vec<Value>> {
    let request = json!({
        "context": {
            "request_id": "r1",
            "trace_id": "00000000000000000000000000000001",
            "stage": "console",
        },
        "sql": sql,
        "max_cost_microusd": 0,
    });
    let engine = &pipeline.query_engine;
    let request = serde_json::from_value(request).unwrap();
    let query_id = engine.run(&request).await.unwrap();
    while engine.status(&query_id).await.unwrap() == QueryStatus::Running {
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let mut rows = Vec::new();
    let mut page = None;
    loop {
        let read = engine.results(&query_id, page.as_deref()).await.unwrap();
        rows.extend(read.rows);
        page = read.next_page.map(|page| page.to_string());
        if page.is_none() {
            return rows;
        }
    }
}

async fn raw_objects(pipeline: &LocalPipeline) -> Vec<RawObjectRef> {
    let mut found = Vec::new();
    for source_id in ["syslog", "cloudtrail"] {
        let partition = kv_keys::raw_object_statuses(&source_id.parse().unwrap());
        let mut page = None;
        loop {
            let read = pipeline
                .kv
                .query(&partition, "", page.as_deref(), 500)
                .await;
            let read = read.unwrap();
            found.extend(read.records.iter().map(|record| {
                let status: RawObjectStatus = serde_json::from_str(&record.value).unwrap();
                status.raw_object
            }));
            page = read.next_page;
            if page.is_none() {
                break;
            }
        }
    }
    found
}
