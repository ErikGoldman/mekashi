//! Kills the real program while senders use it. Nothing it accepted may be lost (invariant I1), and
//! every record must become events or a failure. All records are syslog, so those that go to the
//! CloudTrail source fail.

use std::collections::{HashMap, HashSet};
use std::io::{BufRead, BufReader};
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;
use std::time::Duration;

use local_pipeline::{Inspector, LOCAL_CREDENTIAL, LocalPipeline, PipelineSettings};
use siem_contracts::RawObjectRef;

const KILLS: u64 = 12;
const SENDERS: usize = 6;
const LARGE_BODY_BYTES: usize = 200_000;

struct Program {
    process: Child,
    address: String,
}

impl Program {
    fn start(data: &Path) -> Self {
        let mut process = Command::new(env!("CARGO_BIN_EXE_local-pipeline"))
            .args(["--port", "0", "--batch-interval-ms", "5", "--data"])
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
            thread::sleep(Duration::from_millis(60 + 53 * (kill % 7)));
            program.kill();
            for sender in senders {
                acknowledged.extend(sender.join().unwrap());
            }
        });
    }
    assert!(acknowledged.len() > 100, "only {}", acknowledged.len());

    let settings = PipelineSettings {
        data: folder.path().to_owned(),
        batch_interval: Duration::ZERO,
    };
    let pipeline = Arc::new(LocalPipeline::open(settings).await.unwrap());
    while pipeline.step().await.unwrap() > 0 {}
    for queue in [&pipeline.accepted, &pipeline.announced] {
        let counts = queue.counts().await.unwrap();
        let unfinished = counts.waiting + counts.in_progress + counts.dead_letter;
        assert_eq!(unfinished, 0, "{}", queue.name);
    }

    let inspector = Inspector::new(pipeline.clone());
    let mut announced = HashSet::new();
    for message in pipeline.announced.recent(u32::MAX).await.unwrap() {
        let reference: RawObjectRef = serde_json::from_str(&message.body).unwrap();
        if !announced.insert(reference.path.clone()) {
            continue;
        }
        let (events, failures) = inspector.parse_results(&reference).await.unwrap();
        let events = events.iter().map(|event| event.record_id.as_str());
        let failures = failures.iter().map(|failure| failure.record_id.as_str());
        let parsed: HashSet<&str> = events.chain(failures).collect();
        for record in inspector.read(&reference).await.unwrap().records {
            let record_id = record.envelope_header().unwrap().record_id.to_string();
            assert!(
                parsed.contains(record_id.as_str()),
                "{record_id} is not parsed"
            );
            if let Some(body) = acknowledged.remove(&record_id) {
                assert!(record.body == body, "{record_id} changed");
            }
        }
    }
    assert!(acknowledged.is_empty(), "lost {:?}", acknowledged.keys());
}
