//! Stages whose steps are proved. The program of a stage runs it, and calls the service for everything
//! outside. So the service cannot leave out a step or take two in the wrong order.

use std::fmt::Debug;
use std::sync::Arc;

use async_trait::async_trait;
use borsh::{BorshDeserialize, BorshSerialize};
use serde::{Deserialize, Serialize};

use super::{BatchPlan, ParserVersion, ProgramFailure};
use crate::raw_object::RawRecord;
use crate::{AutomaticFrom, Confidence};

#[path = "../../../../../core/alerter/src/calls.rt"]
mod alerting;
#[path = "../../../../../core/batcher/src/calls.rt"]
mod batching;
#[path = "../../../../../core/committer/src/calls.rt"]
mod committing;
#[path = "../../../../../core/detector/src/calls.rt"]
mod detecting;
#[path = "../../../../../core/investigator/src/calls.rt"]
mod investigating;
#[path = "../../../../../core/parse_worker/src/calls.rt"]
mod parsing;
#[path = "../../../../../core/parser_repairer/src/calls.rt"]
mod repairing;
#[path = "../../../../../core/stages/src/replies.rt"]
mod replies;
#[path = "../../../../../core/group_reviewer/src/calls.rt"]
mod reviewing;
#[path = "../../../../../core/scorer/src/calls.rt"]
mod scoring;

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
    /// Writes the failures to a file for Storage, also when there are none.
    SaveFailures = parsing::SAVE_FAILURES,
    /// Leaves a note for the repairer if there are failures. Not done if a newer parser is live by then.
    NoteFailures = parsing::NOTE_FAILURES,
    /// Writes the events to a file for Storage.
    SaveEvents = parsing::SAVE_EVENTS,
    /// Tells Storage of both files.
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
    /// Tells later stages that the rows of these messages are in the table.
    Announce { messages: Vec<u32> } = committing::ANNOUNCE,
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
    /// For `Announce`: whether later stages heard of each of these messages.
    Announced(Vec<bool>) = committing::ANNOUNCED,
}

/// V27. Turns matches of the detection rules into signals and alerts. If the program fails, every message is
/// retried.
#[derive(Clone, Copy, Debug)]
pub struct Detecting;

impl StageLogic for Detecting {
    const PROGRAM: &str = "detector";
    type Call = DetectingCall;
    type Reply = DetectingReply;
}

/// All but `Load` are about the message that was loaded last. A candidate is named by its place in the
/// reply to `Load`, and `last` is the place of the event that completes its match.
#[derive(Clone, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
#[borsh(use_discriminant = true)]
#[repr(u8)]
pub enum DetectingCall {
    /// Finds what the rules have to look at because of a message. A message is named by its place in the
    /// batch.
    Load { message: u32 } = detecting::LOAD,
    /// Sends the signal to people.
    Alert { candidate: u32, last: u64 } = detecting::ALERT,
    /// Sends the signal to Scoring.
    Score { candidate: u32, last: u64 } = detecting::SCORE,
    /// Sends the signal and its entities to Storage.
    Store { candidate: u32, last: u64 } = detecting::STORE,
    /// Reports how much was looked at.
    Count = detecting::COUNT,
}

#[derive(Clone, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
#[borsh(use_discriminant = true)]
#[repr(u8)]
pub enum DetectingReply {
    /// It failed, or nobody knows whether it happened.
    NotDone = replies::NOT_DONE,
    Done = replies::DONE,
    /// For `Load`: nobody can ever read the message.
    Unusable = replies::UNUSABLE,
    /// For `Load`.
    Candidates(Vec<Candidate>) = detecting::CANDIDATES,
}

/// Events that belong together for one rule. The program decides whether they are a match.
#[derive(Clone, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub struct Candidate {
    /// Whether the rule alerts people unconditionally.
    pub is_mandatory: bool,
    /// How many events must come before the one that completes a match.
    pub at_least: u32,
    /// The oldest first.
    pub events: Vec<EventRole>,
}

#[derive(
    Clone, Copy, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize, Serialize, Deserialize,
)]
#[borsh(use_discriminant = true)]
#[serde(rename_all = "snake_case")]
#[repr(u8)]
pub enum EventRole {
    /// It counts towards the least number, for the events after it.
    Counts = 0,
    Completes = detecting::COMPLETES,
    CompletesAndCounts = detecting::COMPLETES_AND_COUNTS,
}

impl EventRole {
    pub fn completes(self) -> bool {
        self != Self::Counts
    }

    pub fn counts(self) -> bool {
        self != Self::Completes
    }
}

/// V29. Puts signals into groups and cases. If the program fails, every message is retried.
#[derive(Clone, Copy, Debug)]
pub struct Scoring;

impl StageLogic for Scoring {
    const PROGRAM: &str = "scorer";
    type Call = ScoringCall;
    type Reply = ScoringReply;
}

/// All but `Load` are about the signal that was loaded last. A group is named by its place among the groups of
/// the signal. A case has a number, and an older case has a smaller one.
#[derive(Clone, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
#[borsh(use_discriminant = true)]
#[repr(u8)]
pub enum ScoringCall {
    /// A message is named by its place in the batch.
    Load { message: u32 } = scoring::LOAD,
    /// Reads the group as it is now.
    Look { group: u32 } = scoring::LOOK,
    /// Asks whether the signal is listed as a member of the group.
    Ask { group: u32 } = scoring::ASK,
    /// Lists as members all signals that the group forgets if one more is added.
    Keep { group: u32 } = scoring::KEEP,
    /// Writes the group with the signal in it, unless the group has changed since the last `Look`.
    Add {
        group: u32,
        counts: SeverityCounts,
        /// Where the signal goes among the most severe ones.
        place: u64,
        opens_case: bool,
    } = scoring::ADD,
    /// Lists the signal as a member of the group.
    Join { group: u32 } = scoring::JOIN,
    /// Lets people see that nobody looked into the group so far, and asks for a review.
    Review { group: u32, score: u8 } = scoring::REVIEW,
    /// Finds all members of the group.
    Members { group: u32 } = scoring::MEMBERS,
    /// Finds all cases that a signal is in. See [`OWN_SIGNAL`].
    OtherCases { group: u32, signal: u32 } = scoring::OTHER_CASES,
    /// Writes into the history of the group's case that the signal is in it.
    File { group: u32, signal: u32 } = scoring::FILE,
    /// Finds the case that this one was merged into.
    Parent { case: u128 } = scoring::PARENT,
    /// Merges the case into another one, unless it is merged already.
    Adopt { case: u128, parent: u128 } = scoring::ADOPT,
    /// Notes in the group that all its members are in the case.
    Settle { group: u32 } = scoring::SETTLE,
    /// Asks Investigation to look into the case that the group's case was merged into.
    Tell { group: u32, root: u128, score: u8 } = scoring::TELL,
    /// Reports how much was looked at.
    Count = scoring::COUNT,
    /// Gives a case to the group, unless the group has changed since the last `Look`.
    Open { group: u32 } = scoring::OPEN,
}

/// The number of the signal that was loaded last. The members that were listed last have the numbers from 1 on.
pub const OWN_SIGNAL: u32 = scoring::OWN_SIGNAL;

#[derive(Clone, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
#[borsh(use_discriminant = true)]
#[repr(u8)]
pub enum ScoringReply {
    /// It failed, or nobody knows whether it happened.
    NotDone = replies::NOT_DONE,
    Done = replies::DONE,
    /// For `Load`: nobody can ever read the message.
    Unusable = replies::UNUSABLE,
    /// For `Load`.
    Signal {
        /// From 0 for informational to 4 for critical.
        severity: u8,
        groups: u32,
        /// The least score at which a group gets a case.
        investigate_at: u8,
        /// Whether a review asks for a case of the group. Then the signal is one that was counted there before,
        /// and this group is the only one.
        needs_case: bool,
    } = scoring::SIGNAL,
    /// For `Look`.
    Group {
        counts: SeverityCounts,
        /// Of the signals that the group remembers as its most severe, with the most severe first.
        severities: Vec<u8>,
        remembers_it: bool,
        is_common: bool,
        case_state: CaseState,
        /// 0 without a case.
        case: u128,
    } = scoring::GROUP,
    /// For `Ask`.
    IsMember = scoring::IS_MEMBER,
    IsNoMember = scoring::IS_NO_MEMBER,
    /// For `Members`.
    MemberCount(u32) = scoring::MEMBER_COUNT,
    /// For `OtherCases`.
    Cases(Vec<u128>) = scoring::CASES,
    /// For `Parent` and `Adopt`.
    HasNoParent = scoring::HAS_NO_PARENT,
    HasParent(u128) = scoring::HAS_PARENT,
}

/// How many signals of each severity a group has.
#[derive(
    Clone,
    Copy,
    Debug,
    Default,
    PartialEq,
    Eq,
    BorshSerialize,
    BorshDeserialize,
    serde::Serialize,
    serde::Deserialize,
)]
pub struct SeverityCounts {
    pub informational: u64,
    pub low: u64,
    pub medium: u64,
    pub high: u64,
    pub critical: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
#[borsh(use_discriminant = true)]
#[repr(u8)]
pub enum CaseState {
    None = scoring::NO_CASE,
    /// Not all members of the group are known to be in it.
    Open = scoring::OPEN_CASE,
    Settled = scoring::SETTLED_CASE,
}

/// V6. Lets a model look at groups whose score is too low for a case. A message is a group that waits for a
/// review. If the program fails, all of them still wait.
#[derive(Clone, Copy, Debug)]
pub struct Reviewing;

impl StageLogic for Reviewing {
    const PROGRAM: &str = "group_reviewer";
    type Call = ReviewingCall;
    type Reply = ReviewingReply;
}

/// All but `Load` are about the group that was loaded last.
#[derive(Clone, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
#[borsh(use_discriminant = true)]
#[repr(u8)]
pub enum ReviewingCall {
    /// A message is named by its place in the batch.
    Load { message: u32 } = reviewing::LOAD,
    /// Lets nobody else review the group until this time. Fails if the request has changed since it was loaded.
    Claim { until_unix_ms: u64 } = reviewing::CLAIM,
    /// Reads the group as it is now.
    Look = reviewing::LOOK,
    /// Asks a model about the group as it was at the last `Look`.
    Ask = reviewing::ASK,
    /// Lets people see the result.
    Write { score: u8, verdict: ModelVerdict } = reviewing::WRITE,
    /// Asks Scoring for a case of the group, with the result that was written.
    Escalate = reviewing::ESCALATE,
    /// The group no longer waits, unless it has changed since the claim.
    Close = reviewing::CLOSE,
}

#[derive(Clone, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
#[borsh(use_discriminant = true)]
#[repr(u8)]
pub enum ReviewingReply {
    /// It failed, or nobody knows whether it happened.
    NotDone = replies::NOT_DONE,
    Done = replies::DONE,
    /// For `Load`.
    Request {
        now_unix_ms: u64,
        /// Nobody may review the group earlier.
        not_before_unix_ms: u64,
        /// The least score at which a group is investigated without a model.
        investigate_at: u8,
    } = reviewing::REQUEST,
    /// For `Look`.
    Group {
        counts: SeverityCounts,
        is_common: bool,
        has_case: bool,
    } = reviewing::GROUP,
    /// For `Ask`. The model was paid.
    Answer(ModelVerdict) = reviewing::ANSWER,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
#[borsh(use_discriminant = true)]
#[repr(u8)]
pub enum ModelVerdict {
    Escalate = reviewing::SAYS_ESCALATE,
    Dismiss = reviewing::SAYS_DISMISS,
    /// No model was asked, or its answer cannot be used.
    Nothing = reviewing::SAYS_NOTHING,
}

/// V12. Investigates cases. A message is a case that waits for an investigation. If the program fails, all of them
/// still wait.
#[derive(Clone, Copy, Debug)]
pub struct Investigating;

impl StageLogic for Investigating {
    const PROGRAM: &str = "investigator";
    type Call = InvestigatingCall;
    type Reply = InvestigatingReply;
}

/// All but `Load` are about the case that was loaded last.
#[derive(Clone, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
#[borsh(use_discriminant = true)]
#[repr(u8)]
pub enum InvestigatingCall {
    /// A message is named by its place in the batch.
    Load { message: u32 } = investigating::LOAD,
    /// Lets nobody else investigate the case until this time. Fails if the request has changed since it was
    /// loaded.
    Claim { until_unix_ms: u64 } = investigating::CLAIM,
    /// Reads the case as it is now, and what was spent on it.
    Look = investigating::LOOK,
    /// Writes down how much of the case's money is spent or about to be spent. Fails if anybody else has
    /// written there since.
    Reserve { total_microusd: u64 } = investigating::RESERVE,
    /// Asks a model what to do next, and shows it the results so far.
    Ask {
        wants_stronger_model: bool,
        /// The model must report now.
        is_last: bool,
        max_cost_microusd: u64,
    } = investigating::ASK,
    /// Runs the query in the last answer, or the first query, which is always the same. Saves the result.
    Query { max_cost_microusd: u64 } = investigating::QUERY,
    /// Saves the report. For `Unfinished` it says only that nothing was found out.
    Save { outcome: InvestigationOutcome } = investigating::SAVE,
    /// Notes in the history of the case that it has a report.
    File = investigating::FILE,
    /// Sends people an alert about the report.
    Tell = investigating::TELL,
    /// The case no longer waits, unless it has changed since the claim.
    Close = investigating::CLOSE,
}

#[derive(Clone, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
#[borsh(use_discriminant = true)]
#[repr(u8)]
pub enum InvestigatingReply {
    /// It failed, or nobody knows whether it happened. The money for it counts as spent.
    NotDone = replies::NOT_DONE,
    Done = replies::DONE,
    /// For `Load`.
    Request {
        now_unix_ms: u64,
        /// Nobody may investigate the case earlier.
        not_before_unix_ms: u64,
        /// The most that all investigations of the case may cost together.
        limit_microusd: u64,
    } = investigating::REQUEST,
    /// For `Look`.
    Case {
        /// Another case has taken it over, or a person has closed it.
        is_settled: bool,
        /// What was written at the last `Reserve` for this case, by anybody.
        reserved_microusd: u64,
    } = investigating::CASE,
    /// For `Ask`.
    Answer {
        cost_microusd: u64,
        wish: ModelWish,
    } = investigating::ANSWER,
    /// For `Query`.
    Result {
        cost_microusd: u64,
        /// The first saved result of an investigation has the number 0, and the next one 1.
        is_saved: bool,
    } = investigating::RESULT,
}

/// What a model wants to happen next.
#[derive(Clone, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
#[borsh(use_discriminant = true)]
#[repr(u8)]
pub enum ModelWish {
    Query = investigating::WANTS_QUERY,
    StrongerModel = investigating::WANTS_STRONGER_MODEL,
    Report(DraftReport) = investigating::WANTS_TO_REPORT,
    /// It was paid, and gave no answer that can be used.
    Nothing = investigating::WANTS_NOTHING,
    /// No model got the question.
    NotAsked = investigating::WAS_NOT_ASKED,
}

/// What the program must know of a report. A root cause is one of the claims.
#[derive(Clone, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub struct DraftReport {
    pub names_root_cause: bool,
    /// For each claim, the numbers of the saved results that support it.
    pub claims: Vec<Vec<u32>>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
#[borsh(use_discriminant = true)]
#[repr(u8)]
pub enum InvestigationOutcome {
    FoundRootCause = investigating::FOUND_ROOT_CAUSE,
    Inconclusive = investigating::INCONCLUSIVE,
    Unfinished = investigating::UNFINISHED,
}

/// V35. Repairs parsers. A message is a source with logs that a parser could not read. If the program fails, all of them
/// still wait.
#[derive(Clone, Copy, Debug)]
pub struct Repairing;

impl StageLogic for Repairing {
    const PROGRAM: &str = "parser_repairer";
    type Call = RepairingCall;
    type Reply = RepairingReply;
}

/// All but `Load` are about the source that was loaded last.
#[derive(Clone, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
#[borsh(use_discriminant = true)]
#[repr(u8)]
pub enum RepairingCall {
    /// A message is named by its place in the batch.
    Load {
        message: u32,
    } = repairing::LOAD,
    /// Lets nobody else handle the source until this time. Fails if more was noted about it since it was loaded.
    Claim {
        until_unix_ms: u64,
    } = repairing::CLAIM,
    /// Compares the active parser with the ones that could not read some logs.
    Look = repairing::LOOK,
    /// Asks a model for another parser. It hears what was wrong with its last proposal.
    Ask = repairing::ASK,
    /// Runs every check on the last proposal that a parser must pass.
    Check = repairing::CHECK,
    /// Asks another model than the author what it thinks of the proposal.
    Review = repairing::REVIEW,
    /// Lets the proposal go live if V5 allows that.
    Publish = repairing::PUBLISH,
    /// Saves the proposal and its review for a person.
    Keep = repairing::KEEP,
    /// Lets the active parser read every raw file again that has unread records.
    Replay = repairing::REPLAY,
    Tell {
        news: RepairNews,
    } = repairing::TELL,
    /// Notes that no model has to be asked about this cause again.
    GiveUp = repairing::GIVE_UP,
    /// Nothing is left to do for the raw files that were read again.
    Close = repairing::CLOSE,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
#[borsh(use_discriminant = true)]
#[repr(u8)]
pub enum RepairNews {
    OldLogsAreReadAgain = repairing::OLD_LOGS_ARE_READ_AGAIN,
    APersonIsNeeded = repairing::A_PERSON_IS_NEEDED,
    AParserWaitsForAPerson = repairing::A_PARSER_WAITS_FOR_A_PERSON,
}

#[derive(Clone, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
#[borsh(use_discriminant = true)]
#[repr(u8)]
pub enum RepairingReply {
    /// It failed, or nobody knows whether it happened.
    NotDone = replies::NOT_DONE,
    Done = replies::DONE,
    /// For `Load`.
    Request {
        now_unix_ms: u64,
        /// Nobody may handle the source earlier.
        not_before_unix_ms: u64,
    } = repairing::REQUEST,
    /// For `Look`.
    Source(SourceCondition) = repairing::SOURCE,
    /// For `Ask`.
    Answer(RepairAnswer) = repairing::ANSWER,
    /// For `Check`.
    Verdict(ProposalVerdict) = repairing::VERDICT,
    /// For `Review`.
    Reviewed(ProposalReview) = repairing::REVIEWED,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
#[borsh(use_discriminant = true)]
#[repr(u8)]
pub enum SourceCondition {
    /// The active parser cannot read some logs, and only a person can help.
    Hopeless = repairing::IS_HOPELESS,
    /// The active parser is newer than some logs that could not be read.
    Outdated = repairing::IS_OUTDATED,
    /// The active parser cannot read some logs, and a model may help.
    Broken = repairing::IS_BROKEN,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
#[borsh(use_discriminant = true)]
#[repr(u8)]
pub enum RepairAnswer {
    Proposes = repairing::PROPOSES,
    SeesNoRepair = repairing::SEES_NO_REPAIR,
    /// It was paid, and gave no answer that can be used.
    Nothing = repairing::SAYS_NOTHING,
    NotAsked = repairing::WAS_NOT_ASKED,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
#[borsh(use_discriminant = true)]
#[repr(u8)]
pub enum ProposalVerdict {
    Fails = repairing::FAILS,
    Passes = repairing::PASSES,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
#[borsh(use_discriminant = true)]
#[repr(u8)]
pub enum ProposalReview {
    Objects = repairing::OBJECTS,
    Agrees {
        confidence: ReviewConfidence,
        needed: NeededConfidence,
    } = repairing::AGREES,
    /// No other model is there, or it gave no answer that can be used.
    None = repairing::DOES_NOT_REVIEW,
}

/// The program compares it with [`NeededConfidence`] as a number.
#[derive(Clone, Copy, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
#[borsh(use_discriminant = true)]
#[repr(u8)]
pub enum ReviewConfidence {
    Low = 1,
    Medium = 2,
    High = 3,
}

/// The least confidence with which a parser goes live without a person.
#[derive(Clone, Copy, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
#[borsh(use_discriminant = true)]
#[repr(u8)]
pub enum NeededConfidence {
    Low = 1,
    Medium = 2,
    High = 3,
    /// No confidence reaches it.
    PersonAlways = 4,
}

impl From<Confidence> for ReviewConfidence {
    fn from(confidence: Confidence) -> Self {
        match confidence {
            Confidence::Low => Self::Low,
            Confidence::Medium => Self::Medium,
            Confidence::High => Self::High,
        }
    }
}

impl From<AutomaticFrom> for NeededConfidence {
    fn from(from: AutomaticFrom) -> Self {
        match from {
            AutomaticFrom::Low => Self::Low,
            AutomaticFrom::Medium => Self::Medium,
            AutomaticFrom::High => Self::High,
            AutomaticFrom::Never => Self::PersonAlways,
        }
    }
}

/// V31. Sends alerts to every enabled channel. If the program fails, every message is retried.
#[derive(Clone, Copy, Debug)]
pub struct Alerting;

impl StageLogic for Alerting {
    const PROGRAM: &str = "alerter";
    type Call = AlertingCall;
    type Reply = AlertingReply;
}

#[derive(Clone, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
#[borsh(use_discriminant = true)]
#[repr(u8)]
pub enum AlertingCall {
    /// Finds the enabled channels, and which of them have the alert. A message is named by its place in the
    /// batch.
    Load { message: u32 } = alerting::LOAD,
    /// Sends the alert that was loaded last to a channel, and notes that the channel has it. The channel is
    /// named by its place in the reply to `Load`.
    Tell { channel: u64 } = alerting::TELL,
}

#[derive(Clone, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
#[borsh(use_discriminant = true)]
#[repr(u8)]
pub enum AlertingReply {
    /// It failed, or nobody knows whether it happened.
    NotDone = replies::NOT_DONE,
    Done = replies::DONE,
    /// For `Load`: nobody can ever read the message.
    Unusable = replies::UNUSABLE,
    /// For `Load`.
    Channels(Vec<ChannelState>) = alerting::CHANNELS,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
#[borsh(use_discriminant = true)]
#[repr(u8)]
pub enum ChannelState {
    /// Nobody noted that it has the alert.
    Waits = 0,
    HasAlert = alerting::HAS_ALERT,
}
