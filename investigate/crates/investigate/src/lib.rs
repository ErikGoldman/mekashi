//! Finds out what happened in a case. A model says which queries to run, and each claim in its report names the
//! results that support it.

mod case_intake;
mod case_spending;
mod investigation_services;
mod investigator;
mod next_step;
mod question;
mod reports;
mod results;
mod tables;
#[cfg(test)]
mod tests;
mod waiting_cases;

pub use case_intake::CaseIntake;
pub use investigator::{CASE_LIMIT, InvestigationReport, Investigator};
pub use reports::{SavedReport, newest_report};
pub use results::QueryResult;
pub use tables::TABLES;
pub use waiting_cases::{WAITING_CASES, waiting_case_ids};
