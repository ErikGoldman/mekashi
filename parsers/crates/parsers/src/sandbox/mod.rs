//! Runs parser programs in processes of their own, because AI writes some of them and every log is untrusted.
//!
//! Such a process has no environment, no network and no files, and only so much memory and time. It gets one
//! program, and then the records. Whatever it does, only its own records fail.

mod child;
mod frames;

use std::path::PathBuf;
use std::process::Stdio;
use std::time::{Duration, Instant};

use siem_contracts::raw_object::RawRecord;
use siem_contracts::{EnvelopeHeader, ErrorKind, InterfaceError};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
use tokio::process::{Child, ChildStdin, ChildStdout, Command};
use tokio::sync::Mutex;
use tokio::time::timeout;

use crate::runtime::ParsedEvent;
use frames::{LENGTH_BYTES, MAX_REPLY_BYTES, READY, length_of, prefix};

pub use child::{SandboxError, run_in_sandbox};

/// The events of one record, or the reason why there are none. The text can hold log content.
pub type RecordResult = Result<Vec<ParsedEvent>, String>;

/// How to start the process. Its main function calls [`run_in_sandbox`].
#[derive(Clone, Debug)]
pub struct Sandbox {
    pub executable: PathBuf,
    pub arguments: Vec<String>,
    pub limits: SandboxLimits,
}

#[derive(Clone, Copy, Debug)]
pub struct SandboxLimits {
    /// The process stops itself earlier, but only between two steps of the program. After this it is killed.
    pub one_record: Duration,
    /// Afterwards the remaining records fail. Otherwise a slow program could stop its source for hours.
    pub one_raw_file: Duration,
}

impl Default for SandboxLimits {
    fn default() -> Self {
        Self {
            one_record: Duration::from_secs(30),
            one_raw_file: Duration::from_secs(300),
        }
    }
}

/// A program that compiles.
pub struct SandboxedParser {
    sandbox: Sandbox,
    source: String,
    /// Empty after a record that stopped the process. Records wait for each other.
    process: Mutex<Option<Process>>,
}

struct Process {
    /// Killed when it is dropped.
    _child: Child,
    input: ChildStdin,
    output: ChildStdout,
}

impl Sandbox {
    pub fn new(executable: PathBuf, arguments: Vec<String>) -> Self {
        Self {
            executable,
            arguments,
            limits: SandboxLimits::default(),
        }
    }

    /// The inner error is the compiler's report. The outer one says that there is no sandbox, which is no fault of
    /// the program.
    pub async fn compile(
        &self,
        source: &str,
    ) -> Result<Result<SandboxedParser, String>, InterfaceError> {
        let started = self.start(source).await?;
        Ok(started.map(|process| SandboxedParser {
            sandbox: self.clone(),
            source: source.to_owned(),
            process: Mutex::new(Some(process)),
        }))
    }

    async fn start(&self, source: &str) -> Result<Result<Process, String>, InterfaceError> {
        let limit = self.limits.one_record;
        let process = timeout(limit, self.start_empty()).await;
        let process = process.unwrap_or_else(|elapsed| Err(elapsed.into()));
        let mut process = process.map_err(|error| {
            let message = format!("the sandbox for parsers did not start: {error}");
            InterfaceError::new(ErrorKind::Retryable, message)
        })?;
        let compiled = process.exchange(&[source.as_bytes()], limit).await;
        let report = compiled.and_then(|reply| read_json::<Result<(), String>>(&reply));
        Ok(report.flatten().map(|()| process))
    }

    /// Returns once the process has given up its rights.
    async fn start_empty(&self) -> std::io::Result<Process> {
        let mut child = Command::new(&self.executable)
            .args(&self.arguments)
            .env_clear()
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            // It could repeat logs there.
            .stderr(Stdio::null())
            .kill_on_drop(true)
            .spawn()?;
        let mut process = Process {
            input: child.stdin.take().expect("it is piped"),
            output: child.stdout.take().expect("it is piped"),
            _child: child,
        };
        if read_frame(&mut process.output).await? != READY {
            return Err(std::io::Error::other("it is another program"));
        }
        Ok(process)
    }
}

impl SandboxedParser {
    /// Has a result for each record, in the same order.
    pub async fn parse_all(
        &self,
        records: &[RawRecord],
    ) -> Result<Vec<RecordResult>, InterfaceError> {
        let deadline = Instant::now() + self.sandbox.limits.one_raw_file;
        let mut results = Vec::with_capacity(records.len());
        for record in records {
            results.push(match Instant::now() < deadline {
                true => self.parse(record).await?,
                false => Err("the program is too slow for the whole raw file".to_owned()),
            });
        }
        Ok(results)
    }

    pub async fn parse(&self, record: &RawRecord) -> Result<RecordResult, InterfaceError> {
        let header = match record.envelope_header() {
            Ok(header) => to_json(&header),
            Err(error) => return Ok(Err(error.to_string())),
        };
        let mut slot = self.process.lock().await;
        // It goes back only after a reply. Otherwise its late reply could be taken for the next one.
        let mut process = match slot.take() {
            Some(process) => process,
            None => match self.sandbox.start(&self.source).await? {
                Ok(process) => process,
                Err(report) => return Ok(Err(report)),
            },
        };
        let limit = self.sandbox.limits.one_record;
        let reply = match process.exchange(&[&header, &record.body], limit).await {
            Ok(reply) => reply,
            Err(reason) => return Ok(Err(reason)),
        };
        *slot = Some(process);
        // There can be a hundred megabytes, which must not hold up other work on this thread.
        let result =
            tokio::task::spawn_blocking(move || read_json::<RecordResult>(&reply).flatten());
        result.await.map_err(|error| {
            InterfaceError::new(ErrorKind::Retryable, format!("parsing stopped: {error}"))
        })
    }
}

impl Process {
    /// The error is what the program did wrong. The process is of no use after that.
    async fn exchange(&mut self, frames: &[&[u8]], limit: Duration) -> Result<Vec<u8>, String> {
        let exchange = async {
            for frame in frames {
                self.input.write_all(&prefix(frame)).await?;
                self.input.write_all(frame).await?;
            }
            self.input.flush().await?;
            read_frame(&mut self.output).await
        };
        match timeout(limit, exchange).await {
            Ok(Ok(reply)) => Ok(reply),
            Ok(Err(_)) => {
                Err("the program was stopped. It probably needs too much memory".to_owned())
            }
            Err(_) => Err("the program took too long, and was stopped".to_owned()),
        }
    }
}

async fn read_frame(input: &mut (impl AsyncRead + Unpin)) -> std::io::Result<Vec<u8>> {
    let mut length = [0; LENGTH_BYTES];
    input.read_exact(&mut length).await?;
    let length = length_of(length, MAX_REPLY_BYTES)?;
    let mut frame = vec![0; length];
    input.read_exact(&mut frame).await?;
    Ok(frame)
}

fn read_json<T: serde::de::DeserializeOwned>(reply: &[u8]) -> Result<T, String> {
    serde_json::from_slice(reply).map_err(|_| "the sandbox gave no sensible answer".to_owned())
}

fn to_json(header: &EnvelopeHeader) -> Vec<u8> {
    serde_json::to_vec(header).expect("contract records are valid JSON")
}
