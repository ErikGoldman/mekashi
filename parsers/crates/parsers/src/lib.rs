//! Turns raw objects into events. `contracts/PARSERS.md` describes what a parser program gets and
//! returns.

mod entities;
mod fingerprint;
mod give_up;
mod parse_services;
mod parsed_object;
mod promotion;
mod record_marker;
mod repair;
mod runtime;
mod sandbox;
mod staged_files;
mod starter;
mod worker;

pub use give_up::{UnreadableRecord, give_up};
pub use promotion::{
    Candidate, CheckReport, ParserPromoter, PromotionError, PromotionReport, parser_tests,
    test_from_sample, versions,
};
pub use record_marker::RecordMarker;
pub use repair::{Cause, ParserRepairer, RepairReport, UnreadLogs, unread_logs_of};
pub use runtime::{MAX_EVENTS_PER_RECORD, ParsedEvent, Parser, TIME_LIMIT};
pub use sandbox::{
    RecordResult, Sandbox, SandboxError, SandboxLimits, SandboxedParser, run_in_sandbox,
};
pub use staged_files::{StagedFileError, read_events, read_failures};
pub use starter::{STARTER_PARSERS, StarterParser, install_starter_parsers};
pub use worker::{CompiledParsers, ParseWorker};
