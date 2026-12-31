//! Puts signals that share an entity into groups, and groups that need attention into cases. A
//! model reviews the other groups.

mod case;
mod case_opener;
mod case_status;
mod group;
mod group_reviewer;
mod group_store;
mod grouping;
mod reader;
mod records;
mod review_question;
mod review_requests;
mod review_services;
mod score_services;
mod scorer;
#[cfg(test)]
mod tests;
mod verdict_recorder;

pub use case_opener::CaseOpener;
pub use case_status::{CaseStatus, CaseStatusError, CaseStatuses, case_status};
pub use group_reviewer::{GroupReviewer, ReviewReport};
pub use grouping::{
    GroupingError, common_entities, groupings, mark_as_common, reset_grouping, save_grouping,
};
pub use reader::{GroupStatus, ScoreReader};
pub use review_requests::REVIEW_REQUESTS;
pub use scorer::{INVESTIGATE_AT, Scorer};
pub use verdict_recorder::VerdictRecorder;
