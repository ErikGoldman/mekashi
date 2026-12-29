//! Tests of the programs that Bazel built, from outside. A proof cannot find a compiler that
//! translates wrongly, and these can. `make check-core` runs them.

use std::fmt::Debug;
use std::path::PathBuf;
use std::time::Duration;

use decision_programs::ProgramClient;
use serde::Deserialize;
use siem_contracts::decisions::{
    BatchDisposition, BatchFacts, Decision, DecisionProgram, Destination, LENGTH_PREFIX_BYTES,
    MessageFacts, Progress, RawRetention, RecordState, RetentionDecision, RetentionFacts,
    SavedItem,
};
use siem_contracts::identity::sha256;
use siem_contracts::testing::{UnverifiedDisposition, UnverifiedRetention};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::process::{Child, Command};

const DAY_MS: u64 = 86_400_000;
/// Of every known answer.
const REQUEST_ID: u64 = 7;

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

async fn gives_the_known_answers<D: Decision>() {
    let mut program = Raw::start(D::PROGRAM);
    for known in known_answers(D::PROGRAM) {
        let reply = program.ask(&from_hex(&known.request)).await;
        assert_eq!(reply, from_hex(&known.reply), "{}", known.name);
    }
}

/// Every request is refused if it is cut short, too long or of another version.
async fn refuses_damaged_requests_and_goes_on<D: Decision>() {
    let mut program = Raw::start(D::PROGRAM);
    for known in known_answers(D::PROGRAM) {
        let request = from_hex(&known.request);
        for length in 0..request.len() {
            let request_id = if length < 10 { 0 } else { REQUEST_ID };
            let reply = program.ask(&request[..length]).await;
            assert_eq!(reply, refused(request_id), "{}, {length} bytes", known.name);
        }
        let too_long = [&request[..], &[0]].concat();
        assert_eq!(program.ask(&too_long).await, refused(REQUEST_ID));
        let other_version = [&[2], &request[1..]].concat();
        assert_eq!(program.ask(&other_version).await, refused(REQUEST_ID));

        assert_eq!(program.ask(&request).await, from_hex(&known.reply));
    }
}

/// The last byte of `name`'s request is an enum, and `variants` is one more than it has.
async fn refuses_an_unknown_variant<D: Decision>(name: &str, variants: u8) {
    let known = known_answers(D::PROGRAM);
    let known = known.iter().find(|known| known.name == name).unwrap();
    let mut request = from_hex(&known.request);
    *request.last_mut().unwrap() = variants;
    let mut program = Raw::start(D::PROGRAM);
    assert_eq!(program.ask(&request).await, refused(REQUEST_ID));
}

fn refused(request_id: u64) -> Vec<u8> {
    [&request_id.to_le_bytes()[..], &[1]].concat()
}

/// Also shows that the stand-in, which other tests use, follows the proved rule. Returns the
/// answers, so that the caller can check that the cases were a fair mix.
async fn agrees_with_the_stand_in<D>(
    stand_in: impl DecisionProgram<D> + Copy + 'static,
    random_facts: fn(&mut fastrand::Rng) -> D::Question,
    cases: u64,
) -> Vec<D::Answer>
where
    D: Decision,
    D::Question: Debug + Send + Sync,
    D::Answer: Debug + PartialEq + Send,
{
    const PROGRAMS: u64 = 8;
    let mut checks = tokio::task::JoinSet::new();
    for seed in 0..PROGRAMS {
        checks.spawn(async move {
            let program = ProgramClient::<D>::new(finished(D::PROGRAM), Duration::from_secs(10));
            let mut random = fastrand::Rng::with_seed(seed);
            let mut answers = Vec::new();
            for _ in 0..cases / PROGRAMS {
                let facts = random_facts(&mut random);
                let answer = program.ask(&facts).await.unwrap();
                let expected = stand_in.ask(&facts).await.unwrap();
                assert_eq!(answer, expected, "{facts:?}");
                answers.push(answer);
            }
            answers
        });
    }
    checks.join_all().await.into_iter().flatten().collect()
}

#[tokio::test]
async fn raw_retention_gives_the_known_answers() {
    gives_the_known_answers::<RawRetention>().await;
}

#[tokio::test]
async fn batch_disposition_gives_the_known_answers() {
    gives_the_known_answers::<BatchDisposition>().await;
}

#[tokio::test]
async fn raw_retention_refuses_damaged_requests_and_goes_on() {
    refuses_damaged_requests_and_goes_on::<RawRetention>().await;
    refuses_an_unknown_variant::<RawRetention>("expired and complete", 3).await;
}

#[tokio::test]
async fn batch_disposition_refuses_damaged_requests_and_goes_on() {
    refuses_damaged_requests_and_goes_on::<BatchDisposition>().await;
    refuses_an_unknown_variant::<BatchDisposition>("a late success still succeeds", 3).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn raw_retention_agrees_with_the_stand_in_on_a_million_cases() {
    let answers =
        agrees_with_the_stand_in(UnverifiedRetention, random_retention_facts, 1_000_000).await;
    let deletions = answers
        .iter()
        .filter(|answer| **answer == RetentionDecision::Delete)
        .count();
    let is_a_fair_mix = (100_000..900_000).contains(&deletions);
    assert!(is_a_fair_mix, "{deletions} deletions");
}

#[tokio::test(flavor = "multi_thread")]
async fn batch_disposition_agrees_with_the_stand_in_on_many_cases() {
    let plans = agrees_with_the_stand_in(UnverifiedDisposition, random_batch, 400_000).await;
    let destinations: Vec<Destination> = plans
        .into_iter()
        .flat_map(|plan| plan.destinations)
        .collect();
    for destination in [
        Destination::Succeeded,
        Destination::Retry,
        Destination::DeadLetter,
    ] {
        let count = destinations.iter().filter(|d| **d == destination).count();
        assert!(count > destinations.len() / 10, "{count} {destination:?}");
    }
}

/// The program compares every message with every write.
#[tokio::test]
async fn batch_disposition_is_fast_enough_for_the_largest_batch() {
    const MESSAGES: usize = 10_000;
    let digest = |number: usize| sha256(&number.to_le_bytes()).as_bytes().to_vec();
    let facts = BatchFacts {
        max_attempts: 5,
        saved: (0..MESSAGES)
            .map(|number| SavedItem {
                item: digest(number),
                receipt: digest(0),
            })
            .collect(),
        messages: (0..MESSAGES)
            .map(|number| MessageFacts {
                attempt: 1,
                item: digest(number),
                progress: Progress::Tried,
            })
            .collect(),
    };
    let path = finished(BatchDisposition::PROGRAM);
    let program = ProgramClient::<BatchDisposition>::new(path, Duration::from_secs(10));
    let started = std::time::Instant::now();
    let plan = program.ask(&facts).await.unwrap();
    println!("{MESSAGES} messages took {:?}", started.elapsed());
    assert_eq!(plan.destinations, vec![Destination::Succeeded; MESSAGES]);
}

/// Items are short and similar, so that many are equal, or begin alike.
fn random_batch(random: &mut fastrand::Rng) -> BatchFacts {
    fn text(random: &mut fastrand::Rng) -> Vec<u8> {
        random.choice(["", "a", "b", "ab"]).unwrap().into()
    }
    let max_attempts = random.u32(0..=6);
    let saved = (0..random.usize(0..=4))
        .map(|_| SavedItem {
            item: text(random),
            receipt: text(random),
        })
        .collect();
    let messages = (0..random.usize(0..=8))
        .map(|_| MessageFacts {
            attempt: random.u32(0..=8),
            item: text(random),
            progress: match random.u8(0..3) {
                0 => Progress::NotTried,
                1 => Progress::Tried,
                _ => Progress::Unusable,
            },
        })
        .collect();
    BatchFacts {
        max_attempts,
        saved,
        messages,
    }
}

/// Mostly close to the moment when the object expires, and mostly complete.
fn random_retention_facts(random: &mut fastrand::Rng) -> RetentionFacts {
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
