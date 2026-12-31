//! Counts what is spent, alerts people about it, and tells whether a limit is reached that a person set.

mod alerts;
mod counter;
mod limit;
mod recorder;
mod totals;

pub use counter::CostCounter;
pub use limit::{LimitError, LimitStatus, SpendingLimit, save_spending_limit};
pub use recorder::CostRecorder;
pub use totals::{BudgetStatus, SpentSoFar, budgets, save_budget};
