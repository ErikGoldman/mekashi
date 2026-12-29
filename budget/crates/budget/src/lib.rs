//! Counts what is spent and alerts people about it. It never stops work.

mod alerts;
mod counter;
mod recorder;
mod totals;

pub use counter::CostCounter;
pub use recorder::CostRecorder;
pub use totals::{BudgetStatus, SpentSoFar, budgets, save_budget};
