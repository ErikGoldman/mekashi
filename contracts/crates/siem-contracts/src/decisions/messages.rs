//! Questions and answers of V1 to V7 and V17 to V19. The order of fields and of enum variants is
//! part of the format, so a change to either needs a new protocol version.
//!
//! Times are Unix milliseconds. Money is in millionths of a US dollar.

use borsh::{BorshDeserialize, BorshSerialize};

use super::Decision;
use crate::raw_object::RawRecord;

macro_rules! decision {
    ($(#[$doc:meta])* $name:ident, $program:literal, $question:ty => $answer:ty) => {
        $(#[$doc])*
        #[derive(Clone, Copy, Debug)]
        pub struct $name;

        impl Decision for $name {
            const PROGRAM: &str = $program;
            type Question = $question;
            type Answer = $answer;
        }
    };
}

macro_rules! message {
    ($(#[$doc:meta])* pub $kind:ident $name:ident $body:tt) => {
        $(#[$doc])*
        #[derive(Clone, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
        pub $kind $name $body
    };
}

decision! {
    /// V1. If the program fails, the work goes on and the caller raises an alarm.
    ///
    /// One set of totals covers one budget: everything, a stage or a source. The caller stores the
    /// returned totals with compare-and-set, and asks again if another writer won.
    SpendCounter, "spend_counter", SpendFacts => SpendResult
}

message! {
    pub struct SpendFacts {
        pub totals: SpendTotals,
        pub rules: AlertRules,
        /// UTC day as a number, such as 20260115. A later day than the one in `totals` starts a new
        /// daily total, and a new monthly total if the month changed. An earlier day counts as the
        /// day in `totals`.
        pub day: u32,
        pub cost: u64,
    }
}

message! {
    pub struct SpendTotals {
        pub day: u32,
        /// Stays at its largest value instead of overflowing.
        pub spent_today: u64,
        pub spent_this_month: u64,
        /// Highest percent already alerted about today, or 0.
        pub alerted_today: u32,
        pub alerted_this_month: u32,
    }
}

message! {
    pub struct AlertRules {
        /// None or 0 gives no alerts.
        pub daily_limit: Option<u64>,
        pub monthly_limit: Option<u64>,
        /// Ascending.
        pub percents: Vec<u32>,
        /// Alerts again at each further step of this size after the last listed percent, or after
        /// 0 if none is listed. 0 gives no further steps.
        pub every_percent_after: u32,
    }
}

message! {
    pub struct SpendResult {
        pub totals: SpendTotals,
        /// The highest percent that this cost reached for the first time today. One alert is
        /// enough when a cost passes several.
        pub daily_alert: Option<u32>,
        pub monthly_alert: Option<u32>,
    }
}

decision! {
    /// V2. If the program fails, the caller keeps the raw object.
    RawRetention, "raw_retention", RetentionFacts => RetentionDecision
}

message! {
    pub struct RetentionFacts {
        pub now: u64,
        pub written_at: u64,
        /// None keeps the object forever.
        pub ttl_days: Option<u32>,
        /// From the `RawObjectRef`.
        pub record_count: u64,
        /// One entry per record, in order. A list that is shorter or longer than `record_count`
        /// keeps the object.
        pub records: Vec<RecordState>,
    }
}

message! {
    pub enum RecordState { Pending, Parsed, Discarded }
}

message! {
    pub enum RetentionDecision { Keep, Delete }
}

decision! {
    /// V3. If the program fails to encode, the caller keeps the messages in the queue. If it fails
    /// to decode, the caller retries and never skips the object.
    RecordFraming, "record_framing", FramingQuestion => FramingAnswer
}

message! {
    pub enum FramingQuestion {
        Encode(Vec<RawRecord>),
        Decode(Vec<u8>),
    }
}

message! {
    pub enum FramingAnswer {
        Encoded(Vec<u8>),
        Decoded(Vec<RawRecord>),
        /// The framed bytes are not exactly what encoding some list of records gives.
        Damaged,
    }
}

decision! {
    /// V4. If the program fails, the caller retries the batch and commits nothing.
    CommitPlanner, "commit_planner", CommitFacts => CommitPlan
}

message! {
    /// About one raw object in one table.
    pub struct CommitFacts {
        /// The version whose rows are in the table now.
        pub active: Option<ParserVersion>,
        pub incoming: ParserVersion,
    }
}

message! {
    pub struct ParserVersion {
        pub parser_id: String,
        pub promotion_seq: u64,
    }
}

message! {
    pub enum CommitPlan {
        Append,
        /// Replaces the raw object's rows in one atomic commit.
        Replace,
        /// The table already has these rows or newer ones.
        Skip,
        /// Two parsers have the same `promotion_seq`. Commit nothing and raise an alarm.
        Inconsistent,
    }
}

decision! {
    /// V5. If the program fails, the caller does not promote.
    ParserPromotion, "parser_promotion", PromotionFacts => PromotionDecision
}

message! {
    pub struct PromotionFacts {
        /// Highest `promotion_seq` that the source has used, or 0.
        pub last_promotion_seq: u64,
        /// An empty list refuses the parser.
        pub required_checks: Vec<String>,
        /// A check that is listed twice passes only if both results pass.
        pub results: Vec<CheckResult>,
    }
}

message! {
    pub struct CheckResult {
        pub check: String,
        pub passed: bool,
    }
}

message! {
    pub enum PromotionDecision {
        Promote { promotion_seq: u64 },
        Refuse,
    }
}

decision! {
    /// V6. If the program fails, the caller leaves the group unreviewed and retries.
    ///
    /// It does not know about `mandatory_alert`. Detection has already sent those alerts, and the
    /// signals are scored like any other.
    Escalation, "escalation", EscalationFacts => NextStep
}

message! {
    pub struct EscalationFacts {
        pub math_score: u8,
        /// A group at or above this score is investigated when no model reviewed it.
        pub investigate_at: u8,
        pub review: ModelReview,
    }
}

message! {
    pub enum ModelReview {
        /// Not reviewed yet, or no model is usable.
        NotRun,
        /// The model failed, or its output did not match the schema.
        Failed,
        Escalate,
        Dismiss,
    }
}

message! {
    pub enum NextStep {
        Investigate,
        /// Record that no model reviewed it. It must never look benign.
        LeaveUnreviewed,
        /// Only after a model reviewed the group and dismissed it.
        Dismiss,
    }
}

decision! {
    /// V7. If the program fails, the caller retries every message in the batch.
    BatchDisposition, "batch_disposition", BatchFacts => BatchPlan
}

message! {
    pub struct BatchFacts {
        /// A message is given up after this many attempts.
        pub max_attempts: u32,
        /// What the durable writes of this batch saved.
        pub saved: Vec<SavedItem>,
        pub messages: Vec<MessageFacts>,
    }
}

message! {
    pub struct SavedItem {
        /// Computed from what was written, and not copied from the message.
        pub item: Vec<u8>,
        /// What the store returned for the write, such as a version. An empty one is no receipt.
        pub receipt: Vec<u8>,
    }
}

message! {
    /// A message succeeded only if its item is in [`BatchFacts::saved`] with a receipt.
    pub struct MessageFacts {
        /// Starts at 1.
        pub attempt: u32,
        /// Identifies what the message carries, such as a digest. Empty if that is not known.
        pub item: Vec<u8>,
        pub progress: Progress,
    }
}

message! {
    #[derive(Copy)]
    pub enum Progress {
        NotTried,
        Tried,
        /// Nobody can ever process this message.
        Unusable,
    }
}

message! {
    pub struct BatchPlan {
        /// One entry per message, in the same order.
        pub destinations: Vec<Destination>,
    }
}

message! {
    pub enum Destination { Succeeded, Retry, DeadLetter }
}

decision! {
    /// V17. If the program fails, the caller keeps the copy.
    ///
    /// Decides whether the waiting copy of a large request body may be deleted.
    InboxCleanup, "inbox_cleanup", InboxFacts => InboxDecision
}

message! {
    pub struct InboxFacts {
        pub now: u64,
        /// Days from 1970-01-01 to the UTC day on which the copy was written.
        pub written_day: u64,
        /// The copy is kept for at least this many whole days after the day it was written.
        pub keep_days: u32,
        /// The copy that would be deleted.
        pub path: Vec<u8>,
        /// The copy that Ingest marked as being in a raw object. It must be the same one.
        pub finished_path: Vec<u8>,
    }
}

message! {
    #[derive(Copy)]
    pub enum InboxDecision { Keep, Delete }
}

decision! {
    /// V18. If the program fails, the caller stores nothing and retries the messages.
    ///
    /// Splits a list of records into groups that follow each other.
    BatchSplit, "batch_split", SplitFacts => SplitPlan
}

message! {
    pub struct SplitFacts {
        /// Largest group.
        pub max_bytes: u64,
        /// What every group takes, besides its records.
        pub group_overhead: u64,
        /// What each record takes in its group.
        pub record_bytes: Vec<u64>,
    }
}

message! {
    pub struct SplitPlan {
        /// The number of records in each group, in order. Each group is as long as `max_bytes`
        /// allows. A record that is too large by itself gets a group of its own.
        pub group_lengths: Vec<u32>,
    }
}

decision! {
    /// V19. If the program fails, the caller hands on nothing and retries the raw object.
    ///
    /// Decides whether the output of a parser accounts for every record of a raw object.
    ParseAccounting, "parse_accounting", ParseOutput => Accounting
}

message! {
    pub struct ParseOutput {
        /// How many records the raw object has.
        pub record_count: u64,
        /// How many events will be handed on.
        pub event_count: u64,
        /// The records that gave events, with the lowest index first.
        pub parsed: Vec<ParsedRecord>,
        /// Index of each record whose failure will be handed on, with the lowest first.
        pub failed: Vec<u64>,
    }
}

message! {
    pub struct ParsedRecord {
        pub record_index: u64,
        pub events: u32,
    }
}

message! {
    #[derive(Copy)]
    pub enum Accounting {
        /// Every record gave at least one event or exactly one failure, and not both. The events add
        /// up to `event_count`.
        Complete,
        Incomplete,
    }
}

decision! {
    /// V20. For tests, not for services. Checks a record of what Storage did with one raw object in
    /// one table against the protocol that is proved to lose nothing.
    CommitTrace, "commit_trace", TraceFacts => TraceVerdict
}

message! {
    pub struct TraceFacts {
        /// In the order in which they took effect.
        pub steps: Vec<TraceStep>,
    }
}

message! {
    pub struct TraceStep {
        pub kind: StepKind,
        /// The snapshot that the step is based on. 0 is the empty table, and each commit to the
        /// table adds 1, also one for other raw objects. [`StepKind::Sent`] and
        /// [`StepKind::OthersCommitted`] do not use it.
        pub snapshot: u64,
        /// [`StepKind::OthersCommitted`] does not use it.
        pub version: ParserVersion,
    }
}

message! {
    #[derive(Copy)]
    pub enum StepKind {
        /// The queue has a message that asks to commit this version.
        Sent,
        /// The table was asked to commit this version. It refuses if `snapshot` is not its newest.
        CommitTried,
        /// The table has a new snapshot in which this raw object did not change.
        OthersCommitted,
        /// Later stages have a message that this version is in `snapshot`.
        Announced,
        /// The message that asks for this version is gone from the queue.
        Finished,
    }
}

message! {
    #[derive(Copy)]
    pub enum TraceVerdict { Follows, Breaks }
}

decision! {
    /// V21. For tests, not for services. Checks a record of what Ingest did with one log against the
    /// protocol that is proved to lose nothing.
    IngestTrace, "ingest_trace", IngestTraceFacts => TraceVerdict
}

message! {
    pub struct IngestTraceFacts {
        /// In the order in which they took effect.
        pub steps: Vec<IngestStep>,
    }
}

message! {
    #[derive(Copy)]
    pub struct IngestStep {
        pub kind: IngestStepKind,
        /// Which raw file or which waiting body, counted from 0. A kind that is about neither does
        /// not use it.
        pub place: u64,
    }
}

message! {
    #[derive(Copy)]
    pub enum IngestStepKind {
        /// The body was too large for a message, and waits in blob storage.
        BodySaved,
        /// The queue has a message with the whole log.
        SentWhole,
        /// The queue has a message that says where the body waits.
        SentWithBody,
        /// The sender was told that the log is safe, and may forget it.
        Acknowledged,
        /// A raw file has the log.
        FileSaved,
        /// The raw file has a status, without which nothing is ever deleted.
        StatusCreated,
        /// The parsers have a message about the raw file.
        FileAnnounced,
        /// A message with the log is gone from the queue.
        Finished,
        /// The waiting body may be deleted later.
        BodyMarked,
        BodyDeleted,
    }
}
