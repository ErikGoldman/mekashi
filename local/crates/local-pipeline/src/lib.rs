//! Runs every finished stage of the pipeline in one process on one machine, with a page that shows
//! what is in each queue and store. It is a tool for developers, not the product's console.

mod alert_channels;
mod cases;
mod http;
mod inspect;
mod made_up;
mod models;
mod parser_lab;
mod pipeline;
mod pretend_model;
mod seams;
mod search;
mod stage;

pub use http::router;
pub use inspect::{Inspector, RawFile};
pub use parser_lab::parser_sandbox;
pub use pipeline::{
    LOCAL_CREDENTIAL, LocalPipeline, PipelineSettings, install_local_settings, model_providers,
};
pub use seams::{Programs, Queues, Seams};
pub use stage::LocalStage;
