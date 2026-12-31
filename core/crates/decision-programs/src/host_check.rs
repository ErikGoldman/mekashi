use std::fs;
use std::path::Path;
use std::time::Duration;

use borsh::BorshSerialize;
use serde::Deserialize;
use siem_contracts::decisions::{
    Alerting, BatchPlan, BatchStart, Batching, CommitTrace, Committing, Decision, Detecting,
    IngestTrace, Investigating, LENGTH_PREFIX_BYTES, PROTOCOL_VERSION, Parsing, ProgramFailure,
    Repairing, Request, Reviewing, Scoring, StageLogic, StageMessage, StageMessageBody,
    encode_message,
};

use crate::{RunningProgram, within};

const KNOWN_ANSWERS: &str = include_str!("../../../../contracts/suite/decisions.json");
/// Only tests ask them, so no installation has them.
const FOR_TESTS: [&str; 2] = [CommitTrace::PROGRAM, IngestTrace::PROGRAM];
const STAGES: [&str; 9] = [
    Alerting::PROGRAM,
    Batching::PROGRAM,
    Committing::PROGRAM,
    Detecting::PROGRAM,
    Investigating::PROGRAM,
    Parsing::PROGRAM,
    Repairing::PROGRAM,
    Reviewing::PROGRAM,
    Scoring::PROGRAM,
];
const REQUEST_ID: u64 = 7;

#[derive(Deserialize)]
struct KnownAnswer {
    program: String,
    name: String,
    request: String,
    reply: String,
}

/// The messages have no length prefix.
struct Check {
    program: String,
    question: String,
    request: Vec<u8>,
    reply: Vec<u8>,
}

/// What the proofs assume something about. They assume a processor of level 3 and Linux 6.18.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Host {
    pub kernel: String,
    /// Of x86-64, from 1 to 4.
    pub processor_level: u8,
}

#[derive(Debug, thiserror::Error)]
pub enum HostProblem {
    #[error("{program} gives no answer to `{question}`: {failure}")]
    NoAnswer {
        program: String,
        question: String,
        failure: ProgramFailure,
    },
    #[error("{program} gives a wrong answer to `{question}`")]
    WrongAnswer { program: String, question: String },
}

/// Runs the known answers on this very machine, because the proofs only hold for one that behaves as they assume.
/// A program that runs a whole stage has no known answers, so it only gets an empty batch.
pub async fn check_host(programs: &Path, time_limit: Duration) -> Result<Host, HostProblem> {
    for check in known_answers().chain(STAGES.into_iter().map(empty_batch)) {
        check.run(programs, time_limit).await?;
    }
    Ok(this_host())
}

fn known_answers() -> impl Iterator<Item = Check> {
    let known: Vec<KnownAnswer> = serde_json::from_str(KNOWN_ANSWERS).expect("tests read it too");
    known
        .into_iter()
        .filter(|known| !FOR_TESTS.contains(&known.program.as_str()))
        .map(|known| Check {
            request: from_hex(&known.request),
            reply: from_hex(&known.reply),
            program: known.program,
            question: known.name,
        })
}

fn empty_batch(program: &str) -> Check {
    let request = Request {
        protocol_version: PROTOCOL_VERSION,
        request_id: REQUEST_ID,
        question: BatchStart { attempts: vec![] },
    };
    let nothing_to_do = BatchPlan {
        destinations: vec![],
    };
    let reply = StageMessage::<(), _> {
        request_id: REQUEST_ID,
        body: StageMessageBody::Outcome(nothing_to_do),
    };
    Check {
        program: program.to_owned(),
        question: "an empty batch".to_owned(),
        request: content(&request),
        reply: content(&reply),
    }
}

fn content(message: &impl BorshSerialize) -> Vec<u8> {
    let message = encode_message(message).expect("it is small");
    message[LENGTH_PREFIX_BYTES..].to_vec()
}

fn from_hex(hex: &str) -> Vec<u8> {
    let digits = |start| &hex[start..start + 2];
    (0..hex.len())
        .step_by(2)
        .map(|start| u8::from_str_radix(digits(start), 16).expect("tests read it too"))
        .collect()
}

impl Check {
    async fn run(self, programs: &Path, time_limit: Duration) -> Result<(), HostProblem> {
        let (program, question) = (self.program.clone(), self.question.clone());
        match within(time_limit, self.ask(programs)).await {
            Ok(reply) if reply == self.reply => Ok(()),
            Ok(_) => Err(HostProblem::WrongAnswer { program, question }),
            Err(failure) => Err(HostProblem::NoAnswer {
                program,
                question,
                failure,
            }),
        }
    }

    async fn ask(&self, programs: &Path) -> Result<Vec<u8>, ProgramFailure> {
        let path = programs.join(&self.program).join(&self.program);
        let mut program = RunningProgram::start(&path)?;
        let length =
            u32::try_from(self.request.len()).map_err(|_| ProgramFailure::QuestionTooLarge)?;
        program.send(&length.to_le_bytes()).await?;
        program.send(&self.request).await?;
        program.read_message().await
    }
}

fn this_host() -> Host {
    let kernel = fs::read_to_string("/proc/sys/kernel/osrelease");
    Host {
        kernel: kernel.map_or_else(|_| "unknown".to_owned(), |text| text.trim().to_owned()),
        processor_level: processor_level(),
    }
}

/// As the x86-64 psABI defines the levels.
fn processor_level() -> u8 {
    let level_2 = is_x86_feature_detected!("cmpxchg16b")
        && is_x86_feature_detected!("popcnt")
        && is_x86_feature_detected!("sse4.2")
        && is_x86_feature_detected!("ssse3");
    let level_3 = level_2
        && is_x86_feature_detected!("avx2")
        && is_x86_feature_detected!("bmi1")
        && is_x86_feature_detected!("bmi2")
        && is_x86_feature_detected!("f16c")
        && is_x86_feature_detected!("fma")
        && is_x86_feature_detected!("lzcnt")
        && is_x86_feature_detected!("movbe");
    let level_4 = level_3
        && is_x86_feature_detected!("avx512f")
        && is_x86_feature_detected!("avx512bw")
        && is_x86_feature_detected!("avx512cd")
        && is_x86_feature_detected!("avx512dq")
        && is_x86_feature_detected!("avx512vl");
    1 + u8::from(level_2) + u8::from(level_3) + u8::from(level_4)
}
