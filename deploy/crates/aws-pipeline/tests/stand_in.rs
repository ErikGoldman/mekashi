//! Runs the real program with a stand-in for AWS. Everything between the stages goes through S3, SQS, DynamoDB
//! and Glue there.

use std::ffi::OsStr;
use std::fs;
use std::io::{BufRead, BufReader};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::Duration;

use aws_adapters::testing::{
    StandIn, config, create_bucket, create_database, create_queue, create_table, environment,
};
use aws_pipeline::{AwsPipeline, AwsSettings, Places, new_source};
use decision_programs::built_programs;
use pipeline::{Queues, Seams};
use serde_json::{Value, json};
use siem_contracts::query::run_to_end;
use siem_contracts::testing::accept_old_logs;
use siem_contracts::{ExpectedSender, QueryRequest, SourceId, kv_keys};
use tempfile::TempDir;

const PROGRAM: &str = env!("CARGO_BIN_EXE_aws-pipeline");
const NAME: &str = "siem-test";
const QUEUE_PREFIX: &str = "siem_";
const TIME_LIMIT: Duration = Duration::from_secs(180);

struct RunningProgram(Child);

impl RunningProgram {
    fn start(url: &str, part: &str, places: &Places, others: &[(&str, &OsStr)]) -> Self {
        let process = Command::new(PROGRAM)
            .arg(part)
            .envs(environment(url))
            .env("SIEM_BUCKET", &places.bucket)
            .env("SIEM_TABLE", &places.table)
            .env("SIEM_QUEUE_PREFIX", &places.queue_prefix)
            .envs(others.iter().copied())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        Self(process)
    }

    fn pipeline(url: &str, settings: &AwsSettings) -> Self {
        let others = [
            ("SIEM_SECRET_PREFIX", settings.secret_prefix.as_ref()),
            ("SIEM_STORAGE_WORKER", settings.storage_worker.as_os_str()),
            ("SIEM_PROGRAMS", settings.programs.as_os_str()),
        ];
        Self::start(url, "run", &settings.places, &others)
    }

    /// Returns the address too.
    fn endpoint(url: &str, places: &Places) -> (Self, String) {
        let mut program = Self::start(
            url,
            "receive",
            places,
            &[("SIEM_LISTEN", "127.0.0.1:0".as_ref())],
        );
        let mut line = String::new();
        let output = program.0.stdout.take().unwrap();
        BufReader::new(output).read_line(&mut line).unwrap();
        let address = line.trim().strip_prefix("listening on ").unwrap();
        (program, address.to_owned())
    }
}

impl Drop for RunningProgram {
    fn drop(&mut self) {
        self.0.kill().unwrap();
        self.0.wait().unwrap();
    }
}

fn repository() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../..")
}

/// This process has no address of the stand-in in its environment, and without one its worker would ask AWS itself.
fn worker_that_knows(url: &str, folder: &Path) -> PathBuf {
    let worker = repository().join(".venv/bin/storage-worker");
    let variables = environment(url).map(|(name, value)| format!("{name}={value}"));
    let script = format!(
        "#!/bin/sh\nexec env {} {} \"$@\"\n",
        variables.join(" "),
        worker.display()
    );
    let path = folder.join("storage-worker");
    fs::write(&path, script).unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
    path
}

fn settings(storage_worker: PathBuf) -> AwsSettings {
    AwsSettings {
        places: Places {
            bucket: NAME.to_owned(),
            table: NAME.to_owned(),
            queue_prefix: QUEUE_PREFIX.to_owned(),
        },
        secret_prefix: "siem/".to_owned(),
        storage_worker,
        programs: built_programs(),
    }
}

async fn expect_a_silent_machine(seams: &Seams, source_id: &SourceId) {
    let sender: ExpectedSender = serde_json::from_value(json!({
        "schema_version": 1, "source_id": source_id,
        "entity": { "type": "hostname", "value": "gone" }, "is_retired": false,
        "silent_after_minutes": 10, "expected_since": "2026-01-01T00:00:00.000Z",
    }))
    .unwrap();
    let key = kv_keys::expected_sender(source_id, sender.entity.as_ref());
    let value = serde_json::to_string(&sender).unwrap();
    seams.kv.put_if_absent(&key, &value, None).await.unwrap();
}

/// Returns the status of the answer.
fn send(address: &str, credential: &str, body: &[u8]) -> u16 {
    ureq::post(format!("{address}/v1/logs/cloudtrail"))
        .config()
        .http_status_as_error(false)
        .build()
        .header("authorization", format!("Bearer {credential}"))
        .send(body)
        .unwrap()
        .status()
        .as_u16()
}

async fn rows(seams: &Seams, sql: &str) -> Vec<Vec<Value>> {
    let request: QueryRequest = serde_json::from_value(json!({
        "context": {
            "request_id": "r", "trace_id": "00000000000000000000000000000001", "stage": "console",
        },
        "sql": sql,
        "max_cost_microusd": 0,
    }))
    .unwrap();
    let query_id = run_to_end(&*seams.queries, &request).await.unwrap();
    seams.queries.results(&query_id, None).await.unwrap().rows
}

#[tokio::test(flavor = "multi_thread")]
async fn logs_and_silence_become_signals() {
    let stand_in = StandIn::start().await;
    let config = config(&stand_in.url);
    create_bucket(&config, NAME).await;
    create_database(&config).await;
    create_table(&config, NAME).await;
    for name in Queues::new(str::to_owned).all() {
        create_queue(&config, &format!("{QUEUE_PREFIX}{name}")).await;
    }
    let folder = TempDir::new().unwrap();
    let settings = settings(worker_that_knows(&stand_in.url, folder.path()));
    let ours = AwsPipeline::open(&settings, &config, PROGRAM.into())
        .await
        .unwrap();
    let source_id: SourceId = "cloudtrail".parse().unwrap();
    let name = "Test".parse().unwrap();
    let credential = new_source(&settings.places, &config, source_id.clone(), name)
        .await
        .unwrap();
    accept_old_logs(&*ours.seams.kv).await;
    ours.seams.parser_promoter().apply_settings().await.unwrap();
    expect_a_silent_machine(&ours.seams, &source_id).await;
    let _pipeline = RunningProgram::pipeline(&stand_in.url, &settings);
    let (_endpoint, address) = RunningProgram::endpoint(&stand_in.url, &settings.places);
    assert!(ureq::get(format!("{address}/healthz")).call().is_ok());
    assert_eq!(send(&address, "wrong", b"{}"), 401);
    let logs = repository().join("contracts/fixtures/golden/cloudtrail/raw");
    for log in fs::read_dir(logs).unwrap() {
        let body = fs::read(log.unwrap().path()).unwrap();
        assert_eq!(send(&address, &credential, &body), 202);
    }

    let signals = "SELECT DISTINCT rule_id FROM signals ORDER BY rule_id";
    let expected = [
        ["aws_cloudtrail_stopped"],
        ["aws_root_login_without_mfa"],
        // No message starts the search for silent machines, so a job must have done it.
        ["nothing_arrives"],
    ];
    let arrive = async {
        while rows(&ours.seams, signals).await != expected {
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
    };
    let arrived = tokio::time::timeout(TIME_LIMIT, arrive).await;
    let events = rows(&ours.seams, "SELECT count(*) FROM events_current").await;
    let failures = rows(&ours.seams, "SELECT error FROM parse_failures").await;
    assert!(arrived.is_ok(), "{events:?} events, failures: {failures:?}");
}
