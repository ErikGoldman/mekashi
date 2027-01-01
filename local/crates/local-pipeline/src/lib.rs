//! Runs every finished stage of the pipeline in one process on one machine, with a page that shows
//! what is in each queue and store. It is a tool for developers, not the product's console.

/// The allocator of the system keeps several GB after a burst, because each thread has a pool of its own.
#[global_allocator]
static ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

mod alarms;
mod alert_channels;
mod cases;
mod http;
mod inspect;
mod made_up;
mod models;
mod parser_lab;
mod pipeline;
mod pretend_model;
mod search;
mod sign_in_providers;

pub use alarms::{Alarm, AlarmListener, HeardAlarms, log_to_stderr_and_hear_alarms};
pub use http::router;
pub use inspect::{Inspector, RawFile};
pub use pipeline::{
    LOCAL_CREDENTIAL, LocalPipeline, PipelineSettings, install_local_settings, model_providers,
};
