//! Tests of the programs that Bazel built, from outside. A proof cannot find a compiler that
//! translates wrongly, and these can. `make check-core` runs them.

use std::path::PathBuf;
use std::time::Duration;

use decision_programs::ProgramClient;
use serde::Deserialize;
use siem_contracts::decisions::{
    Decision, DecisionProgram, LENGTH_PREFIX_BYTES, RawRetention, RecordState, RetentionDecision,
    RetentionFacts,
};
use siem_contracts::testing::UnverifiedRetention;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::process::{Child, Command};

const DAY_MS: u64 = 86_400_000;

#[derive(Deserialize)]
struct KnownAnswer {
    program: String,
    name: String,
    request: String,
    reply: String,
}

fn repository() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../..")
}

fn finished(program: &str) -> PathBuf {
    repository()
        .join("core/.bazel/bin")
        .join(program)
        .join(program)
}

/// Sends messages as they are, also damaged ones.
struct Raw(Child);

impl Raw {
    fn start(program: &str) -> Self {
        let mut command = Command::new(finished(program));
        command
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .kill_on_drop(true);
        Self(command.spawn().unwrap())
    }

    async fn ask(&mut self, message: &[u8]) -> Vec<u8> {
        let input = self.0.stdin.as_mut().unwrap();
        input
            .write_all(&(message.len() as u32).to_le_bytes())
            .await
            .unwrap();
        input.write_all(message).await.unwrap();
        let output = self.0.stdout.as_mut().unwrap();
        let mut length = [0; LENGTH_PREFIX_BYTES];
        output.read_exact(&mut length).await.unwrap();
        let mut reply = vec![0; u32::from_le_bytes(length) as usize];
        output.read_exact(&mut reply).await.unwrap();
        reply
    }
}

fn known_answers(program: &str) -> Vec<KnownAnswer> {
    let file = repository().join("contracts/suite/decisions.json");
    let all: Vec<KnownAnswer> = serde_json::from_slice(&std::fs::read(file).unwrap()).unwrap();
    let known: Vec<_> = all.into_iter().filter(|a| a.program == program).collect();
    assert!(!known.is_empty());
    known
}

fn from_hex(hex: &str) -> Vec<u8> {
    (0..hex.len())
        .step_by(2)
        .map(|start| u8::from_str_radix(&hex[start..start + 2], 16).unwrap())
        .collect()
}

#[tokio::test]
async fn raw_retention_gives_the_known_answers() {
    let mut program = Raw::start(RawRetention::PROGRAM);
    for known in known_answers(RawRetention::PROGRAM) {
        let reply = program.ask(&from_hex(&known.request)).await;
        assert_eq!(reply, from_hex(&known.reply), "{}", known.name);
    }
}

#[tokio::test]
async fn raw_retention_refuses_damaged_requests_and_goes_on() {
    let mut program = Raw::start(RawRetention::PROGRAM);
    let known = known_answers(RawRetention::PROGRAM).remove(0);
    let request = from_hex(&known.request);
    let refused = |request_id: u64| [&request_id.to_le_bytes()[..], &[1]].concat();
    for length in 0..request.len() {
        let request_id = if length < 10 { 0 } else { 7 };
        let reply = program.ask(&request[..length]).await;
        assert_eq!(reply, refused(request_id), "{length} bytes");
    }
    let too_long = [&request[..], &[0]].concat();
    assert_eq!(program.ask(&too_long).await, refused(7));
    let other_version = [&[2], &request[1..]].concat();
    assert_eq!(program.ask(&other_version).await, refused(7));
    let unknown_state = [&request[..request.len() - 1], &[3]].concat();
    assert_eq!(program.ask(&unknown_state).await, refused(7));

    assert_eq!(program.ask(&request).await, from_hex(&known.reply));
}

/// Also shows that the stand-in, which other tests use, follows the proved rule.
#[tokio::test(flavor = "multi_thread")]
async fn raw_retention_agrees_with_the_stand_in_on_a_million_cases() {
    const PROGRAMS: u64 = 8;
    let mut checks = tokio::task::JoinSet::new();
    for seed in 0..PROGRAMS {
        checks.spawn(count_deletions(seed, 1_000_000 / PROGRAMS));
    }
    let deletions: u64 = checks.join_all().await.into_iter().sum();
    let is_a_fair_mix = (100_000..900_000).contains(&deletions);
    assert!(is_a_fair_mix, "{deletions} deletions");
}

async fn count_deletions(seed: u64, cases: u64) -> u64 {
    let path = finished(RawRetention::PROGRAM);
    let program = ProgramClient::<RawRetention>::new(path, Duration::from_secs(10));
    let mut random = fastrand::Rng::with_seed(seed);
    let mut deletions = 0;
    for _ in 0..cases {
        let facts = random_facts(&mut random);
        let answer = program.ask(&facts).await.unwrap();
        let expected = UnverifiedRetention.ask(&facts).await.unwrap();
        assert_eq!(answer, expected, "{facts:?}");
        deletions += u64::from(answer == RetentionDecision::Delete);
    }
    deletions
}

/// Mostly close to the moment when the object expires, and mostly complete.
fn random_facts(random: &mut fastrand::Rng) -> RetentionFacts {
    let written_at = random.u64(0..=2_000_000_000_000);
    let days = random.u32(0..=60);
    let expiry = written_at + u64::from(days) * DAY_MS;
    let now = match random.u8(0..10) {
        0 => random.u64(..),
        1 => written_at.saturating_sub(random.u64(0..=2)),
        _ => (expiry + random.u64(0..=4)).saturating_sub(1),
    };
    let has_pending = random.u8(0..5) == 0;
    let records: Vec<RecordState> = (0..random.usize(0..=12))
        .map(|_| match random.u8(0..4) {
            0 if has_pending => RecordState::Pending,
            1 => RecordState::Discarded,
            _ => RecordState::Parsed,
        })
        .collect();
    let miscounted = random.u8(0..10) == 0;
    RetentionFacts {
        now,
        written_at,
        ttl_days: (random.u8(0..20) != 0).then_some(days),
        record_count: records.len() as u64 + u64::from(miscounted),
        records,
    }
}
