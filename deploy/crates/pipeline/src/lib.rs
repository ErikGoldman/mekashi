//! Connects the stages with each other. It says nothing about where queues, files and tables are, so the pipeline
//! is the same on this machine and in a cloud.

mod alarms;
mod jobs;
mod outside;
mod paid_changes;
mod part_opener;
mod running_costs;
mod scaling;
mod seams;
mod stage;
mod starter_settings;
mod unrecorded_costs;

pub use alarms::{AlarmRecorder, log_to_stderr_and_hear_alarms};
pub use jobs::{Job, Jobs};
pub use outside::{STORAGE_TIME_LIMIT, WEBHOOK_TIME_LIMIT, model_providers};
pub use paid_changes::PaidChanges;
pub use scaling::{LOOK_INTERVAL, ScaledProgram, Scaler, ScalerSeams};
pub use seams::{
    PARSER_SANDBOX, PROGRAM_TIME_LIMIT, Programs, Queues, Seams, iceberg_tables, parser_sandbox,
};
pub use stage::Stage;
pub use starter_settings::{add_source, install_starter_settings, unless_there};
