//! Chooses the AI model for a task, asks it, and counts what it costs. Code names a task and never a model.

mod gateway;
mod provider;
mod question;
mod registry;
mod selection;

pub use gateway::RegisteredModels;
pub use provider::{ModelProvider, ProviderAnswer, Usage};
pub use question::Question;
pub use registry::{AssignmentError, NewAssignment, assignments, models, save_model};
