use async_trait::async_trait;
use siem_contracts::decisions::{ModelVerdict, Reviewing, ReviewingCall, ReviewingReply, Services};
use siem_contracts::settings::is_common;
use siem_contracts::waiting_list::WaitingList;
use siem_contracts::{GroupModelResult, GroupReview, InterfaceError, ModelOutcome, Timestamp};

use crate::GroupReviewer;
use crate::group::LiveGroup;
use crate::group_store::GroupStore;
use crate::records::{group_review, send};
use crate::review_question::{SIGNALS_SHOWN, question, read_answer};
use crate::review_requests::{WaitingGroup, review_requests};

/// Of what a model wrote, for the table and the page.
const REASON_CHARACTERS: usize = 1_000;

/// Carries out what the program asks for while it reviews the groups in `requests`.
pub(crate) struct ReviewServices<'a> {
    reviewer: &'a GroupReviewer,
    requests: &'a [WaitingGroup],
    current: Option<Current>,
}

/// What is known about the group that was loaded last.
struct Current {
    /// As it was written last.
    request: WaitingGroup,
    live: Option<LiveGroup>,
    /// What the model said, or why there is no verdict.
    reason: Option<String>,
    written: Option<GroupReview>,
}

#[derive(Debug, thiserror::Error)]
enum ServiceError {
    #[error(transparent)]
    Interface(#[from] InterfaceError),
    #[error("no model can review the group: {0}")]
    NoModel(String),
    #[error("the program asked about something that it did not load")]
    Unknown,
}

type Result<T> = std::result::Result<T, ServiceError>;

#[async_trait]
impl Services<Reviewing> for ReviewServices<'_> {
    async fn answer(&mut self, call: ReviewingCall) -> ReviewingReply {
        self.carry_out(call).await.unwrap_or_else(|error| {
            tracing::warn!(%error, "a step of a review failed");
            ReviewingReply::NotDone
        })
    }
}

impl<'a> ReviewServices<'a> {
    pub fn new(reviewer: &'a GroupReviewer, requests: &'a [WaitingGroup]) -> Self {
        Self {
            reviewer,
            requests,
            current: None,
        }
    }

    async fn carry_out(&mut self, call: ReviewingCall) -> Result<ReviewingReply> {
        match call {
            ReviewingCall::Load { message } => return self.load(message),
            ReviewingCall::Look => return self.look().await,
            ReviewingCall::Ask => return self.ask().await,
            ReviewingCall::Claim { until_unix_ms } => self.claim(until_unix_ms).await?,
            ReviewingCall::Write { score, verdict } => self.write(score, verdict).await?,
            ReviewingCall::Escalate => self.escalate().await?,
            ReviewingCall::Close => self.waiting_list().close(&self.current()?.request).await?,
        }
        Ok(ReviewingReply::Done)
    }

    fn load(&mut self, index: u32) -> Result<ReviewingReply> {
        let request = self.requests.get(index as usize);
        let request = request.ok_or(ServiceError::Unknown)?.clone();
        let not_before = request.not_before_unix_ms;
        self.current = Some(Current {
            request,
            live: None,
            reason: None,
            written: None,
        });
        Ok(ReviewingReply::Request {
            now_unix_ms: since_1970(self.reviewer.clock.now().unix_ms().unwrap_or(0)),
            not_before_unix_ms: since_1970(not_before),
            investigate_at: self.reviewer.investigate_at,
        })
    }

    async fn claim(&mut self, until_unix_ms: u64) -> Result<()> {
        let until = i64::try_from(until_unix_ms).map_err(|_| ServiceError::Unknown)?;
        let claimed = self
            .waiting_list()
            .claim(&self.current()?.request, until)
            .await?;
        self.current_mut()?.request = claimed;
        Ok(())
    }

    async fn look(&mut self) -> Result<ReviewingReply> {
        let group = &self.current()?.request.about.group;
        let is_common =
            is_common(&*self.reviewer.kv, &group.entity_type, &group.entity_value).await?;
        let live = self.store().look(group).await?.live;
        let reply = ReviewingReply::Group {
            counts: live.counts,
            is_common,
            has_case: live.case.is_some(),
        };
        self.current_mut()?.live = Some(live);
        Ok(reply)
    }

    async fn ask(&mut self) -> Result<ReviewingReply> {
        let current = self.current()?;
        let live = current.live.as_ref().ok_or(ServiceError::Unknown)?;
        let mut signal_ids = live.signal_ids();
        signal_ids.truncate(SIGNALS_SHOWN);
        let signals = self.store().known_signals(&signal_ids).await?;
        let request = &current.request.about;
        let question = question(&request.group, live, &signals, &request.trace_id);
        let (verdict, reason) = match self.reviewer.models.complete(&question).await? {
            ModelOutcome::Completed { output, .. } => read_answer(output),
            ModelOutcome::Failed { reason, .. } => (
                ModelVerdict::Nothing,
                format!("The model gave no answer: {}", reason.as_str()),
            ),
            ModelOutcome::NoUsableModel { reason } => {
                return Err(ServiceError::NoModel(reason.to_string()));
            }
        };
        self.current_mut()?.reason = Some(shown(&reason));
        Ok(ReviewingReply::Answer(verdict))
    }

    async fn write(&mut self, score: u8, verdict: ModelVerdict) -> Result<()> {
        let review = self.review(score, verdict)?;
        send(&*self.reviewer.reviews, &review).await?;
        self.current_mut()?.written = Some(review);
        Ok(())
    }

    async fn escalate(&self) -> Result<()> {
        let review = self.current()?.written.as_ref();
        let review = review.ok_or(ServiceError::Unknown)?;
        Ok(send(&*self.reviewer.escalations, review).await?)
    }

    fn review(&self, score: u8, verdict: ModelVerdict) -> Result<GroupReview> {
        let current = self.current()?;
        let request = &current.request.about;
        let model_result = match verdict {
            ModelVerdict::Escalate => GroupModelResult::Escalate,
            ModelVerdict::Dismiss => GroupModelResult::DoNotEscalate,
            ModelVerdict::Nothing => GroupModelResult::NotRun,
        };
        let reason = current.reason.clone();
        let reason =
            reason.unwrap_or_else(|| "The score is high enough without a model".to_owned());
        let now: Timestamp = self.reviewer.clock.now();
        Ok(group_review(
            &request.group,
            &request.trace_id,
            score,
            model_result,
            reason,
            now,
        ))
    }

    fn waiting_list(&self) -> WaitingList<'_> {
        review_requests(&*self.reviewer.kv)
    }

    fn store(&self) -> GroupStore<'_> {
        GroupStore(&*self.reviewer.kv)
    }

    fn current(&self) -> Result<&Current> {
        self.current.as_ref().ok_or(ServiceError::Unknown)
    }

    fn current_mut(&mut self) -> Result<&mut Current> {
        self.current.as_mut().ok_or(ServiceError::Unknown)
    }
}

fn shown(reason: &str) -> String {
    match reason.trim() {
        "" => "The model gave no reason".to_owned(),
        reason => reason.chars().take(REASON_CHARACTERS).collect(),
    }
}

fn since_1970(unix_ms: i64) -> u64 {
    u64::try_from(unix_ms).unwrap_or(0)
}
