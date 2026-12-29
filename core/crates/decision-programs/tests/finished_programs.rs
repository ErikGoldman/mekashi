//! Tests of the programs that Bazel built, from outside. A proof cannot find a compiler that
//! translates wrongly, and these can. `make check-core` runs them.

use std::fmt::Debug;
use std::path::PathBuf;
use std::time::Duration;

use decision_programs::ProgramClient;
use serde::Deserialize;
use siem_contracts::decisions::*;
use siem_contracts::identity::sha256;
use siem_contracts::testing::{
    UnverifiedCommitPlanner, UnverifiedCommitTrace, UnverifiedDisposition, UnverifiedInboxCleanup,
    UnverifiedIngestTrace, UnverifiedRetention,
};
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
            let program = client::<D>();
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
async fn every_program_gives_the_known_answers() {
    gives_the_known_answers::<RawRetention>().await;
    gives_the_known_answers::<BatchDisposition>().await;
    gives_the_known_answers::<InboxCleanup>().await;
    gives_the_known_answers::<CommitPlanner>().await;
    gives_the_known_answers::<CommitTrace>().await;
    gives_the_known_answers::<IngestTrace>().await;
}

#[tokio::test]
async fn every_program_refuses_damaged_requests_and_goes_on() {
    refuses_damaged_requests_and_goes_on::<RawRetention>().await;
    refuses_damaged_requests_and_goes_on::<BatchDisposition>().await;
    refuses_damaged_requests_and_goes_on::<InboxCleanup>().await;
    refuses_damaged_requests_and_goes_on::<CommitPlanner>().await;
    refuses_damaged_requests_and_goes_on::<CommitTrace>().await;
    refuses_damaged_requests_and_goes_on::<IngestTrace>().await;
}

#[tokio::test]
async fn unknown_variants_are_refused() {
    refuses_an_unknown_variant::<RawRetention>("expired and complete", 3).await;
    refuses_an_unknown_variant::<BatchDisposition>("a late success still succeeds", 3).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn raw_retention_agrees_with_the_stand_in_on_a_million_cases() {
    let answers =
        agrees_with_the_stand_in(UnverifiedRetention, random_retention_facts, 1_000_000).await;
    let deletions = count(&answers, |answer| *answer == RetentionDecision::Delete);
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
        let found = count(&destinations, |found| *found == destination);
        assert!(found > destinations.len() / 10, "{found} {destination:?}");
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
    let program = client::<BatchDisposition>();
    let started = std::time::Instant::now();
    let plan = program.ask(&facts).await.unwrap();
    println!("{MESSAGES} messages took {:?}", started.elapsed());
    assert_eq!(plan.destinations, vec![Destination::Succeeded; MESSAGES]);
}

#[tokio::test(flavor = "multi_thread")]
async fn inbox_cleanup_agrees_with_the_stand_in_on_many_cases() {
    let answers = agrees_with_the_stand_in(UnverifiedInboxCleanup, random_inbox, 400_000).await;
    let deletions = count(&answers, |answer| *answer == InboxDecision::Delete);
    assert!((40_000..360_000).contains(&deletions), "{deletions}");
}

#[tokio::test(flavor = "multi_thread")]
async fn commit_planner_agrees_with_the_stand_in_on_many_cases() {
    let answers = agrees_with_the_stand_in(UnverifiedCommitPlanner, random_versions, 400_000).await;
    for plan in [
        CommitPlan::Append,
        CommitPlan::Replace,
        CommitPlan::Skip,
        CommitPlan::Inconsistent,
    ] {
        let found = count(&answers, |answer| *answer == plan);
        assert!(found > 40_000, "{found} {plan:?}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn commit_trace_agrees_with_the_stand_in_on_many_cases() {
    let answers = agrees_with_the_stand_in(UnverifiedCommitTrace, random_trace, 400_000).await;
    let following = count(&answers, |answer| *answer == TraceVerdict::Follows);
    assert!((40_000..360_000).contains(&following), "{following}");
}

#[tokio::test(flavor = "multi_thread")]
async fn ingest_trace_agrees_with_the_stand_in_on_many_cases() {
    let answers = agrees_with_the_stand_in(UnverifiedIngestTrace, random_log, 400_000).await;
    let following = count(&answers, |answer| *answer == TraceVerdict::Follows);
    assert!((40_000..360_000).contains(&following), "{following}");
}

fn client<D: Decision>() -> ProgramClient<D> {
    ProgramClient::new(finished(D::PROGRAM), Duration::from_secs(10))
}

fn count<T>(items: &[T], is_counted: impl Fn(&T) -> bool) -> usize {
    items.iter().filter(|item| is_counted(item)).count()
}

/// Mostly close to the moment when the copy may be deleted.
fn random_inbox(random: &mut fastrand::Rng) -> InboxFacts {
    let written_day = random.u64(0..=30_000);
    let keep_days = random.u32(0..=60);
    let first_moment = (written_day + 1 + u64::from(keep_days)) * DAY_MS;
    let now = match random.u8(0..10) {
        0 => random.u64(..),
        _ => (first_moment + random.u64(0..=4)) - 1,
    };
    let path = |random: &mut fastrand::Rng| random.choice(["a", "b", "ab"]).unwrap().into();
    InboxFacts {
        now,
        written_day: if random.u8(0..20) == 0 {
            random.u64(..)
        } else {
            written_day
        },
        keep_days,
        path: path(random),
        finished_path: path(random),
    }
}

/// Numbers and names are often equal, or begin alike.
fn random_versions(random: &mut fastrand::Rng) -> CommitFacts {
    let version = |random: &mut fastrand::Rng| ParserVersion {
        parser_id: random.choice(["", "a", "b", "ab"]).unwrap().into(),
        promotion_seq: match random.u8(0..10) {
            0 => random.u64(..),
            _ => random.u64(0..=2),
        },
    };
    CommitFacts {
        active: (random.u8(0..5) > 0).then(|| version(random)),
        incoming: version(random),
    }
}

/// Mostly follows the protocol for a while, because each step is based on what really happened.
fn random_trace(random: &mut fastrand::Rng) -> TraceFacts {
    let versions = [("a", 1), ("b", 2), ("a", 3)].map(|(parser_id, promotion_seq)| ParserVersion {
        parser_id: parser_id.into(),
        promotion_seq,
    });
    let mut steps: Vec<TraceStep> = versions
        .iter()
        .map(|version| TraceStep {
            kind: StepKind::Sent,
            snapshot: random.u64(..),
            version: version.clone(),
        })
        .collect();
    let mut past: Vec<Option<ParserVersion>> = vec![None];
    for _ in 0..random.usize(0..=8) {
        let newest = past.len() - 1;
        let snapshot = match random.u8(0..12) {
            0 => past.len(),
            1..=3 => random.usize(0..=newest),
            _ => newest,
        };
        let kind = *random
            .choice(&[
                StepKind::CommitTried,
                StepKind::OthersCommitted,
                StepKind::Announced,
                StepKind::Finished,
            ])
            .unwrap();
        let active = past.get(snapshot).cloned().flatten();
        let next = versions.iter().find(|version| {
            let is_newer = |active: &ParserVersion| active.promotion_seq < version.promotion_seq;
            active.as_ref().is_none_or(is_newer)
        });
        let fitting = match kind {
            StepKind::CommitTried => next,
            _ => active.as_ref(),
        };
        let any = random.choice(&versions).unwrap();
        let version = fitting.filter(|_| random.u8(0..20) > 0).unwrap_or(any);
        match kind {
            StepKind::OthersCommitted => past.push(past[newest].clone()),
            StepKind::CommitTried if snapshot == newest => past.push(Some(version.clone())),
            _ => {}
        }
        steps.push(TraceStep {
            kind,
            snapshot: snapshot as u64,
            version: version.clone(),
        });
    }
    TraceFacts { steps }
}

/// The usual steps for one or two copies of a log, some of which are missing, repeated or moved.
fn random_log(random: &mut fastrand::Rng) -> IngestTraceFacts {
    use IngestStepKind::*;
    let mut steps = Vec::new();
    for place in 0..random.u64(1..=2) {
        let sending: &[IngestStepKind] = match random.bool() {
            true => &[SentWhole],
            false => &[BodySaved, SentWithBody],
        };
        let storing = [FileSaved, StatusCreated, FileAnnounced];
        let ending = [Acknowledged, BodyMarked, Finished, BodyDeleted];
        for kind in [sending, &storing, &ending].concat() {
            steps.push(IngestStep { kind, place });
        }
    }
    for _ in 0..random.usize(0..=2) {
        let from = random.usize(0..steps.len());
        let to = random.usize(0..steps.len());
        match random.u8(0..4) {
            0 => drop(steps.remove(from)),
            1 => steps.insert(to, steps[from]),
            2 => steps.swap(from, to),
            _ => steps[from].place = random.u64(0..=2),
        }
    }
    steps.truncate(random.usize(0..=steps.len()));
    IngestTraceFacts { steps }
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
