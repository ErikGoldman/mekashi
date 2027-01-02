//! Shared contracts: record types, portable interfaces, and identity rules.
//!
//! The record types are generated from `contracts/schemas`. Enable the `testing` feature for
//! in-memory fakes of every interface.

mod address;
pub mod batch;
pub mod checked;
pub mod decisions;
pub mod detected_files;
pub mod event_fields;

mod generated;
pub mod identity;
pub mod indexed_values;
mod interface_error;
pub mod interfaces;
pub mod kv_keys;
pub mod last_arrivals;
mod noted_minutes;
pub mod own_logs;
pub mod progress;
pub mod query;
pub mod raw_object;
mod raw_object_status;
mod setting_changes;
pub mod settings;
pub mod table_parts;
pub mod test_log;
#[cfg(feature = "testing")]
pub mod testing;
mod time;
pub mod waiting_list;

pub use address::{is_this_machine, protected_address};
pub use generated::*;
pub use interface_error::{InterfaceError, Result, unquoted};
pub use setting_changes::{SettingEditor, setting_changes};
pub use time::{InvalidTime, SystemClock};
