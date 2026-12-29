//! Runs the programs of the verified core. `contracts/DECISION_MESSAGES.md` describes the messages.

use std::marker::PhantomData;
use std::path::PathBuf;
use std::process::Stdio;
use std::time::Duration;

use async_trait::async_trait;
use siem_contracts::decisions::{
    Decision, DecisionProgram, LENGTH_PREFIX_BYTES, MAX_MESSAGE_BYTES, PROTOCOL_VERSION,
    ProgramFailure, Reply, ReplyBody, Request, decode_message, encode_message,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::process::{Child, ChildStdin, ChildStdout, Command};
use tokio::sync::Mutex;
use tokio::time::timeout;

/// Starts its program at the first question, and again at the next question after a failure.
/// Questions wait for each other.
pub struct ProgramClient<D> {
    path: PathBuf,
    time_limit: Duration,
    /// Empty before the first question, and after a failure.
    running: Mutex<Option<RunningProgram>>,
    decision: PhantomData<D>,
}

struct RunningProgram {
    /// Killed when it is dropped.
    _process: Child,
    input: ChildStdin,
    output: ChildStdout,
    last_request_id: u64,
}

impl<D: Decision> ProgramClient<D> {
    /// `time_limit` is for one question, and includes the start of the program.
    pub fn new(path: PathBuf, time_limit: Duration) -> Self {
        Self {
            path,
            time_limit,
            running: Mutex::default(),
            decision: PhantomData,
        }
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
        let answer = timeout(self.time_limit, program.ask::<D>(question))
            .await
            .map_err(|_| ProgramFailure::TimedOut)??;
        *slot = Some(program);
        Ok(answer)
    }
}

impl RunningProgram {
    fn start(path: &PathBuf) -> Result<Self, ProgramFailure> {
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
        self.last_request_id += 1;
        let request = encode_message(&Request {
            protocol_version: PROTOCOL_VERSION,
            request_id: self.last_request_id,
            question: question.clone(),
        })
        .map_err(|_| ProgramFailure::QuestionTooLarge)?;
        self.input.write_all(&request).await.map_err(stopped)?;
        let reply: Reply<D::Answer> =
            decode_message(&self.read_message().await?).map_err(|_| ProgramFailure::BadReply)?;
        match reply.body {
            // The program cannot always read the ID of a request that it refuses.
            ReplyBody::Refused => Err(ProgramFailure::QuestionRefused),
            ReplyBody::Answer(answer) if reply.request_id == self.last_request_id => Ok(answer),
            ReplyBody::Answer(_) => Err(ProgramFailure::BadReply),
        }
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

fn stopped(_: std::io::Error) -> ProgramFailure {
    ProgramFailure::Stopped
}
