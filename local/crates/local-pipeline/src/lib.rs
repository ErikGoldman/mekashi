//! Runs every finished stage of the pipeline in one process on one machine, with a page that shows
//! what is in each queue and store. It is a tool for developers, not the product's console.

mod http;
mod inspect;
mod pipeline;
mod seams;
mod search;
mod stage;

pub use http::router;
pub use inspect::{Inspector, RawFile};
pub use pipeline::{LOCAL_CREDENTIAL, LocalPipeline, PipelineSettings, install_local_settings};
pub use seams::{Programs, Queues, Seams};
pub use stage::LocalStage;
