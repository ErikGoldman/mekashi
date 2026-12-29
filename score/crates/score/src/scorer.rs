use std::sync::Arc;

use async_trait::async_trait;
use siem_contracts::batch::run_stage;
use siem_contracts::decisions::{Scoring, StageProgram};
use siem_contracts::interfaces::{Clock, Disposition, Handler, Kv, Message, Queue};

use crate::score_services::{Incoming, ScoreServices};

/// The usual least score at which a group gets a case. One signal of high severity is enough.
pub const INVESTIGATE_AT: u8 = 50;

/// Counts each signal in the group of each of its entities. A group whose score reaches `investigate_at`
/// gets a case, and cases that share a signal become one.
///
/// The proved program `core/scorer` runs the stage. [`ScoreServices`] carries the steps out.
///
/// A group with a lower score waits for the [`GroupReviewer`](crate::GroupReviewer). Until then, people can see
/// that nobody looked into it.
pub struct Scorer {
    pub kv: Arc<dyn Kv>,
    /// Receives a [`GroupReview`](siem_contracts::GroupReview) for each change of a group without a case.
    /// Read by Storage.
    pub reviews: Arc<dyn Queue>,
    /// Receives a [`CaseHistory`](siem_contracts::CaseHistory) for each change of a case. Read by Storage.
    pub case_history: Arc<dyn Queue>,
    /// Receives a [`CaseRequest`](siem_contracts::CaseRequest) for each change of a case. Read by
    /// Investigation.
    pub case_requests: Arc<dyn Queue>,
    /// Receives a [`StageStat`](siem_contracts::StageStat) for each signal. Read by Storage.
    pub stats: Arc<dyn Queue>,
    pub clock: Arc<dyn Clock>,
    pub program: Arc<dyn StageProgram<Scoring>>,
    /// The least score at which a group gets a case.
    pub investigate_at: u8,
}

#[async_trait]
impl Handler for Scorer {
    async fn handle(&self, messages: &[Message]) -> Disposition {
        let mut services = ScoreServices::new(self, messages, Incoming::Signals);
        run_stage(&*self.program, &mut services, messages).await
    }
}
