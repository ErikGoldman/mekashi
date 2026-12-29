//! Stages whose steps are proved. The program of a stage runs it, and calls the service for everything
//! outside. So the service cannot leave out a step or take two in the wrong order.

use std::fmt::Debug;
use std::sync::Arc;

use async_trait::async_trait;
use borsh::{BorshDeserialize, BorshSerialize};

use super::{BatchPlan, ParserVersion, ProgramFailure};
use crate::raw_object::RawRecord;

#[path = "../../../../../core/batcher/src/calls.rt"]
mod batching;
#[path = "../../../../../core/committer/src/calls.rt"]
mod committing;
#[path = "../../../../../core/parse_worker/src/calls.rt"]
mod parsing;
#[path = "../../../../../core/stages/src/replies.rt"]
mod replies;

#[derive(Clone, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub struct BatchStart {
    /// How often the queue has delivered each message, this time included.
    pub attempts: Vec<u32>,
}

pub trait StageLogic: Send + Sync + 'static {
    /// File name of the program.
    const PROGRAM: &str;
    type Call: BorshDeserialize + Debug + Send;
    type Reply: BorshSerialize + Debug + Send + Sync;
}

/// What the service does for a program.
#[async_trait]
pub trait Services<S: StageLogic>: Send {
    /// It must not claim a step that may not have happened. The proofs rest on that.
    async fn answer(&mut self, call: S::Call) -> S::Reply;
}

#[async_trait]
pub trait StageProgram<S: StageLogic>: Send + Sync {
    /// After a failure any of the calls may have happened.
    async fn run(
        &self,
        start: &BatchStart,
        services: &mut dyn Services<S>,
    ) -> Result<BatchPlan, ProgramFailure>;
}

#[async_trait]
impl<S: StageLogic, P: StageProgram<S> + ?Sized> StageProgram<S> for Arc<P> {
    async fn run(
        &self,
        start: &BatchStart,
        services: &mut dyn Services<S>,
    ) -> Result<BatchPlan, ProgramFailure> {
        (**self).run(start, services).await
    }
}

/// V22. Moves logs from the queue into raw files. If the program fails, every message is retried.
#[derive(Clone, Copy, Debug)]
pub struct Batching;

impl StageLogic for Batching {
    const PROGRAM: &str = "batcher";
    type Call = BatchingCall;
    type Reply = BatchingReply;
}

/// A message is named by its place in the batch. "The file" is the one that was saved last.
#[derive(Clone, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
#[borsh(use_discriminant = true)]
#[repr(u8)]
pub enum BatchingCall {
    Load {
        message: u32,
    } = batching::LOAD,
    /// Saves a raw file with the logs of these messages, compressed.
    SaveFile {
        members: Vec<u32>,
        framed: Vec<u8>,
    } = batching::SAVE_FILE,
    /// Creates the parse status of the file, in which every record waits.
    CreateStatus = batching::CREATE_STATUS,
    /// Tells the parsers of the file.
    AnnounceFile = batching::ANNOUNCE_FILE,
    /// Reports how much is in the file.
    CountRecords = batching::COUNT_RECORDS,
    /// Allows the deletion of the bodies under `inbox/` that are in the file.
    MarkBodies = batching::MARK_BODIES,
}

#[derive(Clone, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
#[borsh(use_discriminant = true)]
#[repr(u8)]
pub enum BatchingReply {
    /// It failed, or nobody knows whether it happened.
    NotDone = replies::NOT_DONE,
    Done = replies::DONE,
    /// For `Load`: nobody can ever read the message.
    Unusable = replies::UNUSABLE,
    /// For `Load`.
    Log {
        source: Vec<u8>,
        record: RawRecord,
    } = batching::LOG,
}

impl BatchingReply {
    pub fn done_if(is_done: bool) -> Self {
        if is_done { Self::Done } else { Self::NotDone }
    }
}

/// V23. Turns raw files into events and failures. If the program fails, every message is retried.
#[derive(Clone, Copy, Debug)]
pub struct Parsing;

impl StageLogic for Parsing {
    const PROGRAM: &str = "parse_worker";
    type Call = ParsingCall;
    type Reply = ParsingReply;
}

/// All but `Load` are about the raw file that was loaded last.
#[derive(Clone, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
#[borsh(use_discriminant = true)]
#[repr(u8)]
pub enum ParsingCall {
    /// Loads the raw file that a message names. A message is named by its place in the batch.
    Load { message: u32 } = parsing::LOAD,
    /// Gives all records of the file to the parser of their source.
    Parse { records: Vec<RawRecord> } = parsing::PARSE,
    /// Writes the failures to a file for Storage, if there are any.
    SaveFailures = parsing::SAVE_FAILURES,
    /// Tells Storage of that file, if there is one.
    AnnounceFailures = parsing::ANNOUNCE_FAILURES,
    /// Writes the events to a file for Storage.
    SaveEvents = parsing::SAVE_EVENTS,
    /// Tells Storage of that file.
    AnnounceEvents = parsing::ANNOUNCE_EVENTS,
    /// Reports how much was parsed.
    CountRecords = parsing::COUNT_RECORDS,
}

#[derive(Clone, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
#[borsh(use_discriminant = true)]
#[repr(u8)]
pub enum ParsingReply {
    /// It failed, or nobody knows whether it happened.
    NotDone = replies::NOT_DONE,
    Done = replies::DONE,
    /// For `Load`: nobody can ever read the message.
    Unusable = replies::UNUSABLE,
    /// For `Load`.
    RawFile {
        /// As the batcher announced it.
        record_count: u64,
        framed: Vec<u8>,
    } = parsing::RAW_FILE,
    /// For `Parse`.
    Output(ParseOutput) = parsing::OUTPUT,
}

/// What a parser made of the records of one raw file. The program hands it on only if every record gave
/// at least one event or exactly one failure, and not both.
#[derive(Clone, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub struct ParseOutput {
    /// How many events will be handed on.
    pub event_count: u64,
    /// The records that gave events, with the lowest index first.
    pub parsed: Vec<ParsedRecord>,
    /// Index of each record whose failure will be handed on, with the lowest first.
    pub failed: Vec<u64>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub struct ParsedRecord {
    pub record_index: u64,
    pub events: u32,
}

/// V25. Puts rows into a table, each version once, and tells later stages. If the program fails, every
/// message is retried.
#[derive(Clone, Copy, Debug)]
pub struct Committing;

impl StageLogic for Committing {
    const PROGRAM: &str = "committer";
    type Call = CommittingCall;
    type Reply = CommittingReply;
}

/// A message is named by its place in the batch.
#[derive(Clone, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
#[borsh(use_discriminant = true)]
#[repr(u8)]
pub enum CommittingCall {
    /// Reads which rows a message asks for.
    Load { message: u32 } = committing::LOAD,
    /// Asks what the table has now. The next commit is based on it.
    Look = committing::LOOK,
    /// Puts the rows of these messages into the table in one step, in place of those that their keys have.
    /// It must fail if the table has changed since the last look.
    Commit { messages: Vec<u32> } = committing::COMMIT,
    /// Tells later stages that the rows of a message are in the table.
    Announce { message: u32 } = committing::ANNOUNCE,
}

#[derive(Clone, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
#[borsh(use_discriminant = true)]
#[repr(u8)]
pub enum CommittingReply {
    /// It failed, or nobody knows whether it happened.
    NotDone = replies::NOT_DONE,
    Done = replies::DONE,
    /// For `Load`: nobody can ever read the message.
    Unusable = replies::UNUSABLE,
    /// For `Load`.
    Item {
        /// The table has rows of only one version for each key.
        key: Vec<u8>,
        version: ParserVersion,
    } = committing::ITEM,
    /// For `Look`: which version the table has for each message of the batch.
    Table(Vec<Option<ParserVersion>>) = committing::TABLE,
    /// For `Commit`: it can never work, maybe because of only one of the messages.
    Refused = committing::REFUSED,
}
