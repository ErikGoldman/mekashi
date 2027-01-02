//! Runs the real program with a stand-in for AWS. Everything between the stages goes through S3, SQS, DynamoDB
//! and Glue there.

use std::collections::BTreeMap;
use std::ffi::OsStr;
use std::fs;
use std::io::{BufRead, BufReader};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdout, Command, Stdio};
use std::time::Duration;

use aws_adapters::testing::{
    StandIn, config, create_bucket, create_database, create_queue, create_table, environment,
};
use aws_pipeline::{AwsPipeline, AwsSettings, Places, SecretPlace, Stopping, new_source};
use aws_sdk_sqs::types::QueueAttributeName;
use budget::save_spending_limit;
use decision_programs::built_programs;
use detect::watched_senders;
use pipeline::{Job, Queues, Seams};
use serde_json::{Value, json};
use siem_contracts::interfaces::KvKey;
use siem_contracts::query::run_to_end;
use siem_contracts::test_log::TEST_CREDENTIAL;
use siem_contracts::testing::{accept_old_logs, test_editor};
use siem_contracts::{ExpectedSender, QueryRequest, SourceId, kv_keys};
use tempfile::TempDir;

const PROGRAM: &str = env!("CARGO_BIN_EXE_aws-pipeline");
const NAME: &str = "siem-test";
const COUNTS_TABLE: &str = "siem-test-counts";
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
        let price = settings.microusd_per_million_counts.to_string();
        let others = [
            (
                "SIEM_SECRET_PREFIX",
                settings.secrets.secret_prefix.as_ref(),
            ),
            ("SIEM_STORAGE_WORKER", settings.storage_worker.as_os_str()),
            ("SIEM_PROGRAMS", settings.programs.as_os_str()),
            ("SIEM_COUNTS_TABLE", settings.counts_table.as_ref()),
            ("SIEM_MICROUSD_PER_MILLION_COUNTS", price.as_ref()),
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

/// The program that sends the test logs.
struct Watching {
    _program: RunningProgram,
    output: BufReader<ChildStdout>,
}

impl Watching {
    fn next_report(&mut self) -> Value {
        let mut line = String::new();
        self.output.read_line(&mut line).unwrap();
        serde_json::from_str(&line).unwrap()
    }
}

impl RunningProgram {
    fn watch(url: &str, settings: &AwsSettings, address: &str) -> Watching {
        let others = [
            (
                "SIEM_SECRET_PREFIX",
                settings.secrets.secret_prefix.as_ref(),
            ),
            ("SIEM_ADDRESS", address.as_ref()),
        ];
        let mut program = Self::start(url, "watch", &settings.places, &others);
        let output = program.0.stdout.take().unwrap();
        Watching {
            _program: program,
            output: BufReader::new(output),
        }
    }

    fn stop_as_aws_does(mut self) {
        let process = self.0.id().to_string();
        let asked = Command::new("kill").args(["-TERM", &process]).status();
        assert!(asked.unwrap().success());
        assert!(self.0.wait().unwrap().success());
    }
}

/// How many messages of each queue somebody has taken and not finished. Leaves out the alerts: they wait in the same
/// state for their next try, because there is no channel.
async fn messages_in_work(sqs: &aws_sdk_sqs::Client) -> BTreeMap<String, u32> {
    let attribute = QueueAttributeName::ApproximateNumberOfMessagesNotVisible;
    let mut found = BTreeMap::new();
    let queues = Queues::new(str::to_owned);
    for name in queues.all().into_iter().filter(|it| **it != queues.alerts) {
        let full_name = format!("{QUEUE_PREFIX}{name}");
        let queue = sqs.get_queue_url().queue_name(full_name);
        let asked = sqs.get_queue_attributes();
        let asked = asked.set_queue_url(queue.send().await.unwrap().queue_url);
        let answer = asked.attribute_names(attribute.clone()).send().await;
        let count = answer.unwrap().attributes.unwrap()[&attribute]
            .parse()
            .unwrap();
        if count > 0 {
            found.insert(name.clone(), count);
        }
    }
    found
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
        secrets: SecretPlace {
            secret_prefix: "siem/".to_owned(),
        },
        storage_worker,
        programs: built_programs(),
        counts_table: COUNTS_TABLE.to_owned(),
        microusd_per_million_counts: 625_000,
    }
}

/// Of a source without any logs. Otherwise the check could wait until all logs on their way have arrived.
async fn expect_a_silent_machine(seams: &Seams, host: &str) {
    let source_id: SourceId = "quiet".parse().unwrap();
    let sender: ExpectedSender = serde_json::from_value(json!({
        "schema_version": 1, "source_id": source_id,
        "entity": { "type": "hostname", "value": host }, "is_retired": false,
        "silent_after_minutes": 10, "expected_since": "2026-01-01T00:00:00.000Z",
    }))
    .unwrap();
    let key = kv_keys::expected_sender(&source_id, sender.entity.as_ref());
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
    create_table(&config, COUNTS_TABLE).await;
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
    let secrets = settings.secrets.open(&config);
    let test_secret = secrets.client.create_secret();
    let test_secret = test_secret.name(format!("siem/{TEST_CREDENTIAL}"));
    test_secret.send().await.unwrap();
    let credential = new_source(&settings.places, &secrets, &config, source_id.clone(), name);
    let credential = credential.await.unwrap();
    accept_old_logs(&*ours.seams.kv).await;
    ours.seams.parser_promoter().apply_settings().await.unwrap();
    expect_a_silent_machine(&ours.seams, "gone").await;
    let pipeline = RunningProgram::pipeline(&stand_in.url, &settings);
    let (_endpoint, address) = RunningProgram::endpoint(&stand_in.url, &settings.places);
    assert!(ureq::get(format!("{address}/healthz")).call().is_ok());
    assert_eq!(send(&address, "wrong", b"{}"), 401);
    let logs = repository().join("contracts/fixtures/golden/cloudtrail/raw");
    let logs = fs::read_dir(logs).unwrap();
    let logs: Vec<_> = logs
        .map(|log| fs::read(log.unwrap().path()).unwrap())
        .collect();
    for log in &logs {
        assert_eq!(send(&address, &credential, log), 202);
    }
    let mut watch = RunningProgram::watch(&stand_in.url, &settings, &address);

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
    let found = rows(&ours.seams, signals).await;
    assert!(
        arrived.is_ok(),
        "{found:?}, {events:?} events, failures: {failures:?}"
    );

    let first = json!({ "is_entrance_open": true });
    assert_eq!(watch.next_report(), first);
    let delay = watch.next_report()["delay_seconds"].as_u64();
    assert!(delay.is_some_and(|seconds| seconds < 60), "{delay:?}");

    for log in logs.iter().cycle().take(10) {
        assert_eq!(send(&address, &credential, log), 202);
    }
    let sqs = aws_sdk_sqs::Client::new(&config);
    while messages_in_work(&sqs).await.is_empty() {
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    pipeline.stop_as_aws_does();
    assert_eq!(messages_in_work(&sqs).await, BTreeMap::new());

    // Once the limit for a day is spent, the check that a schedule starts does nothing.
    expect_a_silent_machine(&ours.seams, "gone_too").await;
    spend_something(&ours.seams).await;
    for (enabled, noticed) in [(true, 1), (false, 2)] {
        set_limit(&ours.seams, enabled).await;
        let stopping = Stopping::when_asked().unwrap();
        assert!(ours.do_once(Job::CheckSilence, stopping).await);
        let watched = watched_senders(&*ours.seams.kv).await.unwrap();
        let silent = watched.iter().filter(|it| it.silence.is_some());
        assert_eq!(silent.count(), noticed);
    }
}

/// The totals are of a day that is never over.
async fn spend_something(seams: &Seams) {
    let spent = json!({
        "scope": { "kind": "total" }, "day": 99_991_231, "today_microusd": 5, "this_month_microusd": 5,
        "alerted_today": 0, "alerted_this_month": 0,
    });
    let key = KvKey {
        partition: "spent".into(),
        sort: "total".into(),
    };
    seams
        .kv
        .put_if_absent(&key, &spent.to_string(), None)
        .await
        .unwrap();
}

async fn set_limit(seams: &Seams, enabled: bool) {
    let limit = json!({ "schema_version": 1, "enabled": enabled, "daily_limit_microusd": 5 });
    let limit = serde_json::from_value(limit).unwrap();
    let editor = test_editor(&*seams.kv, &*seams.clock);
    save_spending_limit(&editor, &limit).await.unwrap();
}
