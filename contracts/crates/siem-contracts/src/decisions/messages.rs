//! Questions and answers of the programs that only decide. The order of fields and of enum variants is
//! part of the format, so a change to either needs a new protocol version.
//!
//! Times are Unix milliseconds. Money is in millionths of a US dollar.

use borsh::{BorshDeserialize, BorshSerialize};
use serde::Deserialize;

use super::Decision;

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
    /// V32. If the program fails, the caller changes nothing, hands on nothing, and retries.
    ///
    /// Decides what to note about the records of a raw object. The caller asks twice for each parser: with
    /// nothing parsed before it hands on the results, and with the results once they are in the table. It
    /// writes the answer only if the status is still the one that it read.
    RecordMarking, "record_marker", MarkFacts => MarkDecision
}

message! {
    pub struct MarkFacts {
        pub deletion_started: bool,
        /// The parser that `states` is about.
        pub marked_seq: u64,
        pub states: Vec<RecordState>,
        /// The parser that `parsed` is about.
        pub batch_seq: u64,
        /// True for each record that gave events.
        pub parsed: Vec<bool>,
    }
}

message! {
    pub enum MarkDecision {
        /// A newer parser is noted already.
        Older,
        /// Discarded records stay discarded.
        Write { states: Vec<RecordState> },
        /// The two lists are not about the same raw object.
        Mismatch,
        /// The raw object is deleted, or about to be.
        Gone,
    }
}

decision! {
    /// V38. If the program fails, the caller does nothing for the request.
    ///
    /// Decides whether a request of a browser may do what it asks for.
    SessionCheck, "session_check", RequestFacts => RequestDecision
}

message! {
    pub struct RequestFacts {
        /// None if the request names no session, or one that does not exist.
        pub session: Option<SessionFacts>,
        /// That of the session, as it is now.
        pub account: Option<AccountFacts>,
        /// None if the person signed in with a password of this system.
        pub provider: Option<ProviderFacts>,
        /// Whether the request can change anything.
        pub is_change: bool,
        /// Whether the browser says that a page of this system asks.
        pub is_from_our_page: bool,
        /// Whether only admins may do this.
        pub needs_admin: bool,
        /// Whether the person is one now.
        pub is_admin: bool,
        pub now: u64,
    }
}

message! {
    pub struct SessionFacts {
        pub started_at: u64,
        /// At most five minutes before the last use.
        pub last_used: u64,
        /// The number of the account when the session started.
        pub generation: u64,
    }
}

message! {
    pub struct AccountFacts {
        pub is_enabled: bool,
        /// How often all sessions of the account were ended.
        pub generation: u64,
    }
}

message! {
    /// What is known about the person at the provider from which they came.
    pub struct ProviderFacts {
        /// Whether our own settings still let them in from there.
        pub lets_in: bool,
        /// When the provider last said that they may come in.
        pub confirmed_at: u64,
        /// It gave no answer just now, or is being asked already, or cannot be asked.
        pub is_silent: bool,
    }
}

message! {
    pub enum RequestDecision {
        SignIn,
        /// Another page asks for a change, and the person may not know about it.
        ForeignPage,
        /// The caller asks the provider whether the person may still come in. Then it asks here again.
        AskProvider,
        AdminsOnly,
        Pass,
        /// The same, and the caller notes that the session was used.
        PassAndNote,
    }
}

decision! {
    /// V39. If the program fails, the caller refuses the code.
    ///
    /// Decides whether somebody gets in with a code that works once. The caller first notes that the code is used, and
    /// refuses it if somebody else changed the code since it was read.
    OneTimeCode, "one_time_code", CodeFacts => CodeDecision
}

message! {
    pub struct CodeFacts {
        pub now: u64,
        pub expires_at: u64,
        pub is_used: bool,
        /// Whether whoever has the code may use it, for example because it is the browser that got it.
        pub is_right: bool,
    }
}

message! {
    pub enum CodeDecision {
        Refuse,
        Use,
    }
}

decision! {
    /// V34. If the program fails, the caller changes nothing, and retries.
    ///
    /// Decides whether a case is closed. The caller writes the answer only if the case is still as it was read.
    CaseStatusRule, "case_status", CaseFacts => CaseDecision
}

message! {
    pub struct CaseFacts {
        /// How often the case has got new signals.
        pub changes: u64,
        pub event: CaseEvent,
    }
}

message! {
    pub enum CaseEvent {
        /// Scoring named signals, and this many of them are new to the case.
        Named { new_signals: u64 },
        /// A person who saw the case after this many changes gave a verdict.
        Judged { changes_seen: u64 },
    }
}

message! {
    pub enum CaseDecision {
        /// The case stays open or closed, as it is.
        Keep,
        Open { changes: u64 },
        Close,
    }
}

message! {
    pub struct ParserVersion {
        pub parser_id: String,
        pub promotion_seq: u64,
    }
}

decision! {
    /// V8. Chooses the model for a call. If the program fails, the caller asks no model, and retries.
    ModelSelection, "model_choice", ModelFacts => ModelDecision
}

message! {
    pub struct ModelFacts {
        pub task: Task,
        /// The most that the call can use, so that the limit on its cost holds.
        pub input_tokens: u32,
        pub output_tokens: u32,
        pub max_cost_microusd: u64,
        /// The primary and then the fallback of the task.
        pub models: Vec<ModelCandidate>,
    }
}

message! {
    pub enum Task {
        ParserRepair,
        GroupReview,
        InvestigateSimple,
        InvestigateComplex,
        /// The only one that sees no log content.
        DraftAlertPayload,
        ParserReview,
    }
}

message! {
    pub struct ModelCandidate {
        pub enabled: bool,
        pub may_receive_log_content: bool,
        pub has_structured_output: bool,
        pub has_tool_use: bool,
        /// Its provider did not answer this call.
        pub is_down: bool,
        pub context_limit_tokens: u32,
        pub input_microusd_per_million_tokens: u64,
        pub output_microusd_per_million_tokens: u64,
    }
}

message! {
    pub enum ModelDecision {
        /// The place in `models`.
        Use { index: u32 },
        NoUsableModel,
        /// Each usable model could cost more than the limit.
        TooExpensive,
        /// Every model that could be used is down.
        AllDown,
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
    /// V13. If the program fails, the caller changes nothing, asks again later and raises an alarm.
    ///
    /// Decides whether somebody who should send logs has gone silent. The caller stores what it notes with
    /// compare-and-set, and only then sends the signal.
    SilenceCheck, "silence_check", SilenceFacts => SilenceDecision
}

message! {
    pub struct SilenceFacts {
        pub now: u64,
        /// When its last log arrived.
        pub last_seen: u64,
        /// It is silent once nothing arrived for this many milliseconds.
        pub limit: u64,
        pub is_retired: bool,
        /// What was noted by an earlier check.
        pub silence: Option<NotedSilence>,
    }
}

message! {
    #[derive(Copy)]
    pub struct NotedSilence {
        pub noticed_at: u64,
        /// Its signal was sent.
        pub is_told: bool,
    }
}

message! {
    #[derive(Copy)]
    pub enum SilenceDecision {
        /// Note that it is not silent.
        NotSilent,
        /// What is noted stays.
        GoesOn,
        /// Note a silence from `last_seen` that was noticed `now` and that nobody was told of.
        Begins,
    }
}

decision! {
    /// V14. If the program fails, the caller reads every file and raises an alarm.
    ///
    /// Decides which files of events a query about one entity has to read.
    QueryRoute, "query_route", RouteFacts => RouteDecision
}

message! {
    pub struct RouteFacts {
        pub files: Vec<FileFacts>,
    }
}

message! {
    /// What the value index says about a file.
    #[derive(Copy, Deserialize)]
    #[serde(rename_all = "snake_case")]
    pub enum FileFacts {
        /// It does not have the file yet.
        NotIndexed,
        /// No event in the file is about the entity.
        HasNothing,
        HasSomething,
    }
}

message! {
    pub struct RouteDecision {
        /// Whether to read each file, in the same order.
        pub reads: Vec<bool>,
    }
}

decision! {
    /// V40. If the program fails, the caller changes nothing and retries.
    ///
    /// Decides whether an Iceberg table may change, and what the new snapshot takes over from the one before. The
    /// caller writes that, and then swaps the pointer to the metadata file only if it is still the one that it read.
    TableChange, "table_change", ChangeFacts => ChangeDecision
}

message! {
    pub struct ChangeFacts {
        /// The snapshot that the change is based on. 0 is a table without snapshots, here and in `head`.
        pub base: u64,
        pub head: u64,
        /// A random number from 1 to 2^63 - 1.
        pub new_snapshot: u64,
        pub last_sequence: u64,
        pub last_updated: u64,
        pub now: u64,
        /// How many older metadata files the table will list, with the one that it has now.
        pub known_metadata_files: u32,
        /// All snapshots of the table.
        pub snapshots: Vec<u64>,
        pub manifests: Vec<ManifestFacts>,
    }
}

message! {
    #[derive(Copy)]
    pub struct ManifestFacts {
        /// How many data files the table has through this manifest.
        pub live: u32,
        /// How many of these leave the table.
        pub leaving: u32,
    }
}

message! {
    pub enum ChangeDecision {
        /// Somebody else changed the table.
        Conflict,
        /// Another snapshot has the number already.
        NumberIsTaken,
        /// The metadata contradicts itself.
        Damaged,
        Write(SnapshotPlan),
    }
}

message! {
    pub struct SnapshotPlan {
        pub sequence: u64,
        /// Never earlier than the last change, even if the clock went back.
        pub time: u64,
        /// How many metadata files to delete after the swap, the oldest first.
        pub forgotten: u32,
        /// One for each manifest, in the same order.
        pub manifests: Vec<ManifestFate>,
    }
}

message! {
    #[derive(Copy)]
    pub enum ManifestFate {
        Drop,
        Keep,
        /// A new manifest has the files that stay.
        Rewrite,
    }
}

decision! {
    /// V41. If the program fails, the caller changes nothing and retries.
    ///
    /// Decides in which data files a commit has to look for the rows that it replaces.
    RowSearch, "row_search", SearchFacts => SearchDecision
}

message! {
    pub struct SearchFacts {
        /// Texts in one column.
        pub wanted: Vec<Vec<u8>>,
        pub files: Vec<KeyBounds>,
    }
}

message! {
    /// No text of the column in this file is before `lowest` or after `highest`, by the order of their bytes.
    pub struct KeyBounds {
        /// If not, the other two say nothing.
        pub are_known: bool,
        pub lowest: Vec<u8>,
        pub highest: Vec<u8>,
    }
}

message! {
    pub struct SearchDecision {
        /// Whether to read each file, in the same order.
        pub reads: Vec<bool>,
    }
}

decision! {
    /// V42. If the program fails, the caller merges nothing and tries again later.
    ///
    /// Decides which small data files become one.
    MergeChoice, "merge_choice", MergeFacts => MergeDecision
}

message! {
    pub struct MergeFacts {
        /// Only smaller files are merged.
        pub small_bytes: u64,
        /// Of all files of one merge.
        pub most_bytes: u64,
        pub least_files: u32,
        /// Neighbours are merged, so the caller sorts by partition, and then by size.
        pub files: Vec<MergeCandidate>,
    }
}

message! {
    #[derive(Copy)]
    pub struct MergeCandidate {
        /// The files of one partition have the same number.
        pub partition: u32,
        pub bytes: u64,
    }
}

message! {
    /// `count` files from the position `start`. A count of 0 merges nothing.
    #[derive(Copy)]
    pub struct MergeDecision {
        pub start: u32,
        pub count: u32,
    }
}

decision! {
    /// V36. If the program fails, the caller changes nothing, asks again later and raises an alarm.
    ///
    /// Decides whether many weak signals about one entity, spread over weeks, get a signal of their own. The
    /// caller stores a finding with compare-and-set, and only then sends its signal.
    SlowAttackRule, "slow_attack", SlowAttackFacts => SlowAttackDecision
}

message! {
    pub struct SlowAttackFacts {
        pub now: u64,
        /// How many weak signals there were about the entity.
        pub signals: u64,
        pub least_signals: u64,
        /// How many different rules they are from.
        pub rules: u64,
        pub least_rules: u64,
        /// The least time between two findings about one entity, in milliseconds.
        pub pause: u64,
        /// A person marked the entity as common, such as the shared address of a gateway.
        pub is_common: bool,
        /// What was noted by an earlier look.
        pub finding: Option<NotedFinding>,
    }
}

message! {
    #[derive(Copy)]
    pub struct NotedFinding {
        pub found_at: u64,
        /// Its signal was sent.
        pub is_told: bool,
    }
}

message! {
    #[derive(Copy)]
    pub enum SlowAttackDecision {
        Nothing,
        /// Send the signal about what is noted.
        Tell,
        /// Note a finding of `now` that nobody was told of.
        Found,
    }
}

decision! {
    /// V37. If the program fails, the caller changes nothing, asks again later and raises an alarm.
    ///
    /// Decides whether a source suddenly sends far fewer or far more logs than usual. The caller stores a finding
    /// with compare-and-set, and only then sends its signal.
    VolumeCheck, "volume_check", VolumeFacts => VolumeDecision
}

message! {
    pub struct VolumeFacts {
        pub now: u64,
        /// How many logs came from the source in the period that is checked.
        pub logs: u64,
        /// Fewer logs than this are never compared.
        pub least_logs: u64,
        /// How many times as many logs are far more.
        pub factor: u64,
        /// A source is left alone until it is known for so many days.
        pub least_days: u64,
        /// The least time between two findings about one source, in milliseconds.
        pub pause: u64,
        /// How many logs came in the same period of each earlier day on which the source was known.
        pub usual: Vec<u64>,
        /// What was noted by an earlier look.
        pub finding: Option<NotedFinding>,
    }
}

message! {
    #[derive(Copy)]
    pub enum VolumeDecision {
        Nothing,
        /// Send the signal about what is noted.
        Tell,
        /// Note that at `now` there were far fewer logs than on every earlier day, and that nobody was told.
        Drop,
        /// The same for far more logs.
        Surge,
    }
}

decision! {
    /// V43.
    ///
    /// Decides whether a machine is never up to date, and in which way.
    LatenessCheck, "lateness_check", LatenessFacts => LatenessDecision
}

message! {
    pub struct LatenessFacts {
        /// A gap below this means that the machine was up to date, in milliseconds.
        pub limit: u64,
        /// A machine is left alone until it has sent something in so many hours.
        pub least_hours: u64,
        /// Gaps that differ by less are about the same, in milliseconds.
        pub step: u64,
        /// For each hour in which something arrived, how old the newest log was then, in milliseconds. The oldest hour
        /// is first.
        pub gaps: Vec<u64>,
    }
}

message! {
    #[derive(Copy)]
    pub enum LatenessDecision {
        /// It was up to date at least once, or it sent nothing.
        IsCurrent,
        TooEarly,
        /// It is always late by about the same.
        SameGap,
        /// It is late by more and more.
        FallsBehind,
        /// It is late by less and less, so it will be up to date.
        CatchesUp,
        /// It is late by more at times, and by less at others.
        Varies,
    }
}

decision! {
    /// V44. If the program fails, the caller changes nothing and asks again at its next look.
    ///
    /// Decides how many copies of a program should run, from the work in one of its queues. A program with several queues
    /// gets the largest answer.
    CopiesChoice, "copies_wanted", CopiesFacts => CopiesDecision
}

message! {
    #[derive(Copy)]
    pub struct CopiesFacts {
        /// Pieces of work that nobody has taken.
        pub waiting: u64,
        /// Pieces of work that a copy has taken and not finished.
        pub in_work: u64,
        /// How many copies there should be since the last decision.
        pub wanted: u64,
        /// How many have started.
        pub running: u64,
        /// There are never more.
        pub most: u64,
        /// For how long nothing waited and the number stayed the same, in milliseconds.
        pub calm: u64,
        /// After so much calm there are too many copies.
        pub shrink_after: u64,
        /// After so much calm the last copy can go, if it does nothing.
        pub rest_after: u64,
    }
}

message! {
    #[derive(Copy)]
    pub struct CopiesDecision {
        pub copies: u64,
    }
}

decision! {
    /// V46. If the program fails, the caller reads the events.
    ///
    /// Decides whether the detector has to read the events of a group, or its running counts already say that there is
    /// nothing new to find.
    LookCheck, "look_check", LookFacts => LookDecision
}

message! {
    #[derive(Copy)]
    pub struct LookFacts {
        /// So many events that count must come before the one that completes a match.
        pub at_least: u32,
        /// Can be too high, but never too low. The same holds for `completing`.
        pub counting: u64,
        pub completing: u64,
        /// False if the group can have events that nobody counted.
        pub is_every_event_counted: bool,
        /// Everybody knows of a match of the group already.
        pub is_reported: bool,
    }
}

message! {
    #[derive(Copy)]
    pub enum LookDecision {
        Skip,
        Look,
    }
}

decision! {
    /// V45. If the program fails, the caller goes on as before and asks again at its next look.
    ///
    /// Decides whether the work pauses, because as much was spent today as a person allowed.
    SpendingLimitRule, "spending_limit", LimitFacts => LimitDecision
}

message! {
    #[derive(Copy)]
    pub struct LimitFacts {
        /// In millionths of a dollar. None if nobody wants a limit.
        pub daily_limit: Option<u64>,
        /// UTC day as a number, such as 20260115.
        pub today: u32,
        /// The day of the last cost.
        pub last_day: u32,
        /// On that day, in millionths of a dollar.
        pub spent: u64,
    }
}

message! {
    #[derive(Copy)]
    pub enum LimitDecision {
        GoOn,
        /// Until the day is over, or a person changes the limit.
        Pause,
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
