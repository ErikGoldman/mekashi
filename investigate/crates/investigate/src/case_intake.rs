use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use score::CaseStatuses;
use siem_contracts::batch::run_stage;
use siem_contracts::decisions::{
    Alerting, AlertingCall, AlertingReply, ChannelState, Services, StageProgram,
};
use siem_contracts::interfaces::{Clock, Disposition, Handler, Kv, Message};
use siem_contracts::{CaseRequest, Result, unquoted};

use crate::waiting_cases::{merge, waiting_cases};

/// Puts each case that Scoring asks about on the list of the [`Investigator`](crate::Investigator), and opens it again
/// if a person had closed it.
///
/// The proved program `core/alerter` runs it, because it promises what is needed here too: a message is finished
/// only if everybody who must have it confirmed that. Here that is the status of the case and then the list.
pub struct CaseIntake {
    pub kv: Arc<dyn Kv>,
    pub clock: Arc<dyn Clock>,
    pub program: Arc<dyn StageProgram<Alerting>>,
    pub statuses: CaseStatuses,
    /// Signals often come together, and Storage needs a moment to put them into their table.
    pub wait_for_more: Duration,
}

#[async_trait]
impl Handler for CaseIntake {
    async fn handle(&self, messages: &[Message]) -> Disposition {
        let mut services = IntakeServices {
            intake: self,
            messages,
            current: None,
        };
        run_stage(&*self.program, &mut services, messages).await
    }
}

impl CaseIntake {
    async fn put_on_list(&self, request: &CaseRequest) -> Result<()> {
        let now = self.clock.now().unix_ms().unwrap_or(0);
        let wait = i64::try_from(self.wait_for_more.as_millis()).unwrap_or(i64::MAX);
        let list = waiting_cases(&*self.kv);
        let earliest = now.saturating_add(wait);
        list.ask(&request.case_id, earliest, |before| merge(before, request))
            .await
    }
}

/// In this order. The investigator skips a closed case, so the status has to change before the list.
const CASE_STATUS: u64 = 0;
const WAITING_LIST: u64 = 1;
const CHANNELS: usize = 2;

struct IntakeServices<'a> {
    intake: &'a CaseIntake,
    messages: &'a [Message],
    current: Option<CaseRequest>,
}

#[async_trait]
impl Services<Alerting> for IntakeServices<'_> {
    async fn answer(&mut self, call: AlertingCall) -> AlertingReply {
        match call {
            AlertingCall::Load { message } => self.load(message),
            AlertingCall::Tell { channel } => self.tell(channel).await,
        }
    }
}

impl IntakeServices<'_> {
    fn load(&mut self, index: u32) -> AlertingReply {
        let Some(message) = self.messages.get(index as usize) else {
            return AlertingReply::NotDone;
        };
        match serde_json::from_str(&message.body) {
            Ok(request) => {
                self.current = Some(request);
                AlertingReply::Channels(vec![ChannelState::Waits; CHANNELS])
            }
            Err(error) => {
                let (message_id, error) = (&message.message_id, unquoted(&error));
                tracing::error!(
                    message_id,
                    error,
                    "alarm: nobody can read a request for an investigation"
                );
                AlertingReply::Unusable
            }
        }
    }

    async fn tell(&self, channel: u64) -> AlertingReply {
        let Some(request) = &self.current else {
            return AlertingReply::NotDone;
        };
        let told = match channel {
            CASE_STATUS => {
                let noted = self.intake.statuses.note_signals(request).await;
                noted.map_err(|error| error.to_string())
            }
            WAITING_LIST => {
                let noted = self.intake.put_on_list(request).await;
                noted.map_err(|error| error.to_string())
            }
            _ => Err("there is no such channel".to_owned()),
        };
        match told {
            Ok(()) => AlertingReply::Done,
            Err(error) => {
                tracing::warn!(%error, "a request for an investigation is not noted yet");
                AlertingReply::NotDone
            }
        }
    }
}
