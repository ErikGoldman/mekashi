use async_trait::async_trait;
use siem_contracts::batch::run_stage;
use siem_contracts::interfaces::{Disposition, Handler, Message};

use crate::Scorer;
use crate::score_services::{Incoming, ScoreServices};

/// Opens a case for each group that a review escalated. Each message is a
/// [`GroupReview`](siem_contracts::GroupReview).
///
/// The program of the scorer does this too, so that only one program opens and merges cases.
pub struct CaseOpener(pub Scorer);

#[async_trait]
impl Handler for CaseOpener {
    async fn handle(&self, messages: &[Message]) -> Disposition {
        let mut services = ScoreServices::new(&self.0, messages, Incoming::Escalations);
        run_stage(&*self.0.program, &mut services, messages).await
    }
}
