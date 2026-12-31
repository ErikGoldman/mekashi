//! Runs the programs of the verified core. `contracts/DECISION_MESSAGES.md` describes the messages.

use std::marker::PhantomData;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;

use async_trait::async_trait;
use borsh::{BorshDeserialize, BorshSerialize};
use siem_contracts::decisions::{
    BatchPlan, BatchStart, Decision, DecisionProgram, LENGTH_PREFIX_BYTES, MAX_MESSAGE_BYTES,
    PROTOCOL_VERSION, ProgramFailure, Reply, ReplyBody, Request, Services, StageLogic,
    StageMessage, StageMessageBody, StageProgram, decode_message, encode_message,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::process::{Child, ChildStdin, ChildStdout, Command};
use tokio::sync::Mutex;
use tokio::time::timeout;

mod host_check;

pub use host_check::{Host, HostProblem, check_host};

/// Where Bazel puts the programs in this checkout. For tests.
pub fn built_programs() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../.bazel/bin")
}

/// Starts its program at the first question, and again at the next question after a failure.
/// Questions wait for each other, and so do runs of a stage.
pub struct ProgramClient<P> {
    path: PathBuf,
    time_limit: Duration,
    /// Empty before the first question, and after a failure.
    running: Mutex<Option<RunningProgram>>,
    program: PhantomData<P>,
}

struct RunningProgram {
    /// Killed when it is dropped.
    _process: Child,
    input: ChildStdin,
    output: ChildStdout,
    last_request_id: u64,
}

impl<P> ProgramClient<P> {
    /// `time_limit` is for one answer or call of the program, and includes its start.
    pub fn new(path: PathBuf, time_limit: Duration) -> Self {
        Self {
            path,
            time_limit,
            running: Mutex::default(),
            program: PhantomData,
        }
    }
}

impl<S: StageLogic> ProgramClient<S> {
    /// `programs` has the programs as Bazel built them, each in a folder of its own.
    pub fn of_stage(programs: &Path, time_limit: Duration) -> Self {
        Self::new(programs.join(S::PROGRAM).join(S::PROGRAM), time_limit)
    }
}

impl<D: Decision> ProgramClient<D> {
    /// `programs` is as in [`ProgramClient::of_stage`].
    pub fn of_decision(programs: &Path, time_limit: Duration) -> Self {
        Self::new(programs.join(D::PROGRAM).join(D::PROGRAM), time_limit)
    }
}

#[async_trait]
impl<D: Decision> DecisionProgram<D> for ProgramClient<D> {
    async fn ask(&self, question: &D::Question) -> Result<D::Answer, ProgramFailure> {
        let mut slot = self.running.lock().await;
        // It goes back only after a good answer. A failure, or a caller that stops waiting, drops it
        // here. Otherwise its late reply could be taken for the next answer.
        let mut program = match slot.take() {
            Some(program) => program,
            None => RunningProgram::start(&self.path)?,
        };
        let answer = within(self.time_limit, program.ask::<D>(question)).await?;
        *slot = Some(program);
        Ok(answer)
    }
}

#[async_trait]
impl<S: StageLogic> StageProgram<S> for ProgramClient<S> {
    async fn run(
        &self,
        start: &BatchStart,
        services: &mut dyn Services<S>,
    ) -> Result<BatchPlan, ProgramFailure> {
        let mut slot = self.running.lock().await;
        // As for a question, only a program that finished goes back.
        let mut program = match slot.take() {
            Some(program) => program,
            None => RunningProgram::start(&self.path)?,
        };
        let outcome = program.run(start, services, self.time_limit).await?;
        *slot = Some(program);
        Ok(outcome)
    }
}

impl RunningProgram {
    fn start(path: &Path) -> Result<Self, ProgramFailure> {
        let mut process = Command::new(path)
            .env_clear()
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .kill_on_drop(true)
            .spawn()
            .map_err(|error| {
                tracing::error!(%error, path = %path.display(), "a decision program did not start");
                ProgramFailure::Stopped
            })?;
        Ok(Self {
            input: process.stdin.take().expect("it is piped"),
            output: process.stdout.take().expect("it is piped"),
            _process: process,
            last_request_id: 0,
        })
    }

    async fn ask<D: Decision>(
        &mut self,
        question: &D::Question,
    ) -> Result<D::Answer, ProgramFailure> {
        let request = self.next_request(question.clone());
        let reply: Reply<D::Answer> = self.exchange(&request).await?;
        match reply.body {
            // The program cannot always read the ID of a request that it refuses.
            ReplyBody::Refused => Err(ProgramFailure::QuestionRefused),
            ReplyBody::Answer(answer) if reply.request_id == self.last_request_id => Ok(answer),
            ReplyBody::Answer(_) => Err(ProgramFailure::BadReply),
        }
    }

    /// The time limit does not count the time that the services take.
    async fn run<S: StageLogic>(
        &mut self,
        start: &BatchStart,
        services: &mut dyn Services<S>,
        time_limit: Duration,
    ) -> Result<BatchPlan, ProgramFailure> {
        let request = self.next_request(start.clone());
        let mut message: StageMessage<S::Call, BatchPlan> =
            within(time_limit, self.exchange(&request)).await?;
        loop {
            let call = match message.body {
                StageMessageBody::Refused => return Err(ProgramFailure::QuestionRefused),
                _ if message.request_id != self.last_request_id => {
                    return Err(ProgramFailure::BadReply);
                }
                StageMessageBody::Outcome(outcome) => return Ok(outcome),
                StageMessageBody::Call(call) => call,
            };
            let reply = services.answer(call).await;
            message = within(time_limit, self.exchange(&reply)).await?;
        }
    }

    fn next_request<Question>(&mut self, question: Question) -> Request<Question> {
        self.last_request_id += 1;
        Request {
            protocol_version: PROTOCOL_VERSION,
            request_id: self.last_request_id,
            question,
        }
    }

    async fn exchange<Sent: BorshSerialize, Received: BorshDeserialize>(
        &mut self,
        message: &Sent,
    ) -> Result<Received, ProgramFailure> {
        let message = encode_message(message).map_err(|_| ProgramFailure::QuestionTooLarge)?;
        self.send(&message).await?;
        decode_message(&self.read_message().await?).map_err(|_| ProgramFailure::BadReply)
    }

    async fn send(&mut self, bytes: &[u8]) -> Result<(), ProgramFailure> {
        self.input.write_all(bytes).await.map_err(stopped)
    }

    async fn read_message(&mut self) -> Result<Vec<u8>, ProgramFailure> {
        let mut length = [0; LENGTH_PREFIX_BYTES];
        self.output.read_exact(&mut length).await.map_err(stopped)?;
        let length = u32::from_le_bytes(length) as usize;
        if length > MAX_MESSAGE_BYTES {
            return Err(ProgramFailure::BadReply);
        }
        let mut message = vec![0; length];
        self.output
            .read_exact(&mut message)
            .await
            .map_err(stopped)?;
        Ok(message)
    }
}

async fn within<T>(
    time_limit: Duration,
    work: impl Future<Output = Result<T, ProgramFailure>>,
) -> Result<T, ProgramFailure> {
    timeout(time_limit, work)
        .await
        .map_err(|_| ProgramFailure::TimedOut)?
}

fn stopped(_: std::io::Error) -> ProgramFailure {
    ProgramFailure::Stopped
}
