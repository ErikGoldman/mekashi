use std::sync::Arc;

use siem_contracts::Result;
use siem_contracts::batch::run_stage;
use siem_contracts::decisions::{Reviewing, StageProgram};
use siem_contracts::interfaces::{Clock, Kv, Message, ModelGateway, Queue};

use crate::review_requests::{WaitingGroup, review_requests};
use crate::review_services::ReviewServices;

/// Lets a model look at the groups whose score is too low for a case. A group is reviewed again after it has
/// changed, but at most once every five minutes.
///
/// The proved program `core/group_reviewer` runs it, with the rule V6. [`ReviewServices`] carries the steps out.
pub struct GroupReviewer {
    pub kv: Arc<dyn Kv>,
    pub models: Arc<dyn ModelGateway>,
    /// Receives a [`GroupReview`](siem_contracts::GroupReview) for each group that was reviewed. Read by
    /// Storage.
    pub reviews: Arc<dyn Queue>,
    /// Receives the [`GroupReview`](siem_contracts::GroupReview) of each group that needs a case. Read by the
    /// [`CaseOpener`](crate::CaseOpener).
    pub escalations: Arc<dyn Queue>,
    pub clock: Arc<dyn Clock>,
    pub program: Arc<dyn StageProgram<Reviewing>>,
    /// The least score at which a group is investigated without a model. The same as that of the scorer.
    pub investigate_at: u8,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ReviewReport {
    pub finished: usize,
    /// They were reviewed a short time ago, or something failed.
    pub still_waiting: usize,
}

impl GroupReviewer {
    /// Reviews every group that waits and is due. Call it every few seconds.
    pub async fn review_waiting(&self) -> Result<ReviewReport> {
        let mut report = ReviewReport::default();
        let mut page = None;
        loop {
            let found = review_requests(&*self.kv).waiting(page.as_deref()).await?;
            self.review(&found.waiting, &mut report).await;
            page = found.next_page;
            if page.is_none() {
                return Ok(report);
            }
        }
    }

    async fn review(&self, requests: &[WaitingGroup], report: &mut ReviewReport) {
        if requests.is_empty() {
            return;
        }
        let messages: Vec<Message> = requests.iter().map(as_message).collect();
        let mut services = ReviewServices::new(self, requests);
        let disposition = run_stage(&*self.program, &mut services, &messages).await;
        report.finished += disposition.succeeded.len();
        report.still_waiting += disposition.retry.len();
    }
}

/// No queue holds it. Whatever is not finished still waits in the KV store.
fn as_message(request: &WaitingGroup) -> Message {
    Message {
        message_id: request.key.sort.clone(),
        body: String::new(),
        attempt: 1,
    }
}
