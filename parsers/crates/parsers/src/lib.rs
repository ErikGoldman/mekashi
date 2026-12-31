//! Turns raw objects into events. `contracts/PARSERS.md` describes what a parser program gets and
//! returns.

mod entities;
mod event_settings;
mod event_times;
mod fingerprint;
mod give_up;
mod group_fields;
mod index_settings;
mod parse_services;
mod parsed_object;
mod promotion;
mod proposals;
mod record_marker;
mod repair;
mod runtime;
mod sandbox;
mod staged_files;
mod starter;
mod worker;

pub use event_times::{
    UNLIKELY_TIME, event_time_settings, remove_own_event_times, save_event_times,
};
pub use give_up::{UnreadableRecord, give_up};
pub use group_fields::{group_field_settings, remove_own_group_fields, save_group_fields};
pub use index_settings::{
    FoundField, IndexSettingError, fields_of, index_field_settings, preview_index,
    save_index_fields, save_index_types,
};
pub use promotion::{
    Candidate, CheckReport, ParserPromoter, PromotionError, PromotionReport, parser_tests,
    test_from_sample, versions,
};
pub use proposals::{
    parser_acceptances, remove_own_parser_acceptance, save_parser_acceptance, waiting_proposals,
};
pub use record_marker::RecordMarker;
pub use repair::{Cause, ParserRepairer, RepairReport, UNREAD_LOGS, UnreadLogs, unread_logs_of};
pub use runtime::{MAX_EVENTS_PER_RECORD, ParsedEvent, Parser, TIME_LIMIT};
pub use sandbox::{
    RecordResult, Sandbox, SandboxError, SandboxLimits, SandboxedParser, run_in_sandbox,
};
pub use staged_files::{StagedFileError, read_events, read_failures, write_events};
pub use starter::{STARTER_PARSERS, StarterParser, install_starter_parsers};
pub use worker::{CompiledParsers, ParseWorker};
