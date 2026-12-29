//! Turns raw objects into events. `contracts/PARSERS.md` describes what a parser program gets and
//! returns.

mod entities;
mod fingerprint;
mod parse_services;
mod parsed_object;
mod runtime;
mod staged_files;
mod starter;
mod worker;

pub use runtime::{MAX_EVENTS_PER_RECORD, ParsedEvent, Parser, TIME_LIMIT};
pub use staged_files::{StagedFileError, read_events, read_failures};
pub use starter::{STARTER_PARSERS, StarterParser, install_starter_parsers};
pub use worker::{CompiledParsers, ParseWorker};
