use std::collections::BTreeMap;
use std::slice;

use async_trait::async_trait;
use siem_contracts::decisions::{
    OWN_SIGNAL, Scoring, ScoringCall, ScoringReply, Services, SeverityCounts,
};
use siem_contracts::interfaces::Message;
use siem_contracts::settings::is_common;
use siem_contracts::{CaseChange, GroupReview, InterfaceError, Severity, Sha256, Signal, TraceId};

use crate::Scorer;
use crate::case::CaseNumber;
use crate::group::{GroupId, Limits, LiveCase, SevereSignal, severity_number};
use crate::group_store::{GroupStore, Seen};
use crate::records::{case_history, case_request, not_reviewed, send, stat};
use crate::review_requests::ask_for_review;

/// Carries out what the program asks for while it handles one batch. Every step can be repeated.
pub(crate) struct ScoreServices<'a> {
    scorer: &'a Scorer,
    messages: &'a [Message],
    incoming: Incoming,
    current: Option<Current>,
}

/// What the messages are.
#[derive(Clone, Copy)]
pub(crate) enum Incoming {
    Signals,
    /// Each names a group that needs a case.
    Escalations,
}

/// What is known about the signal that was loaded last.
struct Current {
    signal_id: Sha256,
    severity: Severity,
    trace_id: TraceId,
    /// None for an escalation, because its signal was counted before.
    new_signal: Option<Signal>,
    groups: Vec<GroupId>,
    last_look: Option<Look>,
    /// By the place of the group. The program knows a member by its place in this list, so a group is listed only once
    /// for each message.
    members: BTreeMap<u32, Vec<Sha256>>,
    /// How many of the groups have a case that Investigation knows of.
    cases: u64,
}

struct Look {
    group: u32,
    seen: Seen,
    /// They hold until the next look. If they changed in between, the group could forget a signal that nobody listed.
    limits: Limits,
}

#[derive(Debug, thiserror::Error)]
enum ServiceError {
    #[error("nobody can read the message: {0}")]
    Unreadable(#[source] serde_json::Error),
    #[error(transparent)]
    Interface(#[from] InterfaceError),
    #[error("the program asked about something that it did not load")]
    Unknown,
}

type Result<T> = std::result::Result<T, ServiceError>;

#[async_trait]
impl Services<Scoring> for ScoreServices<'_> {
    async fn answer(&mut self, call: ScoringCall) -> ScoringReply {
        self.carry_out(call).await.unwrap_or_else(|error| {
            tracing::warn!(%error, "a step of scoring failed");
            match error {
                ServiceError::Unreadable(_) => ScoringReply::Unusable,
                _ => ScoringReply::NotDone,
            }
        })
    }
}

impl<'a> ScoreServices<'a> {
    pub fn new(scorer: &'a Scorer, messages: &'a [Message], incoming: Incoming) -> Self {
        Self {
            scorer,
            messages,
            incoming,
            current: None,
        }
    }

    async fn carry_out(&mut self, call: ScoringCall) -> Result<ScoringReply> {
        match call {
            ScoringCall::Load { message } => return self.load(message).await,
            ScoringCall::Look { group } => return self.look(group).await,
            ScoringCall::Ask { group } => return self.ask(group).await,
            ScoringCall::Members { group } => return self.list_members(group).await,
            ScoringCall::OtherCases { group, signal } => {
                return self.find_cases(group, signal).await;
            }
            ScoringCall::Parent { case } => return self.find_parent(CaseNumber(case)).await,
            ScoringCall::Adopt { case, parent } => {
                return self.merge(CaseNumber(case), CaseNumber(parent)).await;
            }
            ScoringCall::Keep { group } => self.keep(group).await?,
            ScoringCall::Add {
                group,
                counts,
                place,
                opens_case,
            } => self.add(group, counts, place, opens_case).await?,
            ScoringCall::Open { group } => self.open(group).await?,
            ScoringCall::Join { group } => self.join(group).await?,
            ScoringCall::Review { group, score } => self.review(group, score).await?,
            ScoringCall::File { group, signal } => self.file(group, signal).await?,
            ScoringCall::Settle { group } => self.settle(group).await?,
            ScoringCall::Tell { group, root, score } => {
                self.tell(group, CaseNumber(root), score).await?;
            }
            ScoringCall::Count => self.count().await?,
        }
        Ok(ScoringReply::Done)
    }

    async fn load(&mut self, index: u32) -> Result<ScoringReply> {
        self.current = None;
        let message = self.messages.get(index as usize);
        let message = message.ok_or(ServiceError::Unknown)?;
        let current = match self.incoming {
            Incoming::Signals => self.new_signal(message).await?,
            Incoming::Escalations => self.escalated_group(message).await?,
        };
        let reply = ScoringReply::Signal {
            severity: severity_number(current.severity),
            groups: current.groups.len() as u32,
            investigate_at: self.scorer.investigate_at,
            needs_case: matches!(self.incoming, Incoming::Escalations),
        };
        self.current = Some(current);
        Ok(reply)
    }

    async fn new_signal(&self, message: &Message) -> Result<Current> {
        let signal: Signal =
            serde_json::from_str(&message.body).map_err(ServiceError::Unreadable)?;
        Ok(Current {
            signal_id: signal.signal_id.clone(),
            severity: signal.severity,
            trace_id: signal.trace_id.clone(),
            groups: self.store().groups_of_new(&signal).await?,
            new_signal: Some(signal),
            last_look: None,
            members: BTreeMap::new(),
            cases: 0,
        })
    }

    /// Any signal of the group will do. It leads to the case like a new one.
    async fn escalated_group(&self, message: &Message) -> Result<Current> {
        let review: GroupReview =
            serde_json::from_str(&message.body).map_err(ServiceError::Unreadable)?;
        let group = GroupId {
            entity_type: review.entity_type,
            entity_value: review.entity_value,
            window_start: review.window_start,
        };
        let live = self.store().look(&group).await?.live;
        let signal_id = live.signal_ids().into_iter().next();
        let signal_id = signal_id.ok_or(ServiceError::Unknown)?;
        let known = self
            .store()
            .known_signals(slice::from_ref(&signal_id))
            .await?;
        let known = known.into_iter().next().ok_or(ServiceError::Unknown)?;
        Ok(Current {
            signal_id,
            severity: known.severity,
            trace_id: review.trace_id,
            groups: vec![group],
            new_signal: None,
            last_look: None,
            members: BTreeMap::new(),
            cases: 0,
        })
    }

    async fn look(&mut self, group: u32) -> Result<ScoringReply> {
        let current = self.current()?;
        let id = current.group(group)?;
        let is_common = is_common(&*self.scorer.kv, &id.entity_type, &id.entity_value).await?;
        let limits = self.store().limits(id).await?;
        let seen = self.store().look(id).await?;
        let live = &seen.live;
        let severities = live.severe.iter();
        let reply = ScoringReply::Group {
            counts: live.counts,
            severities: severities
                .map(|severe| severity_number(severe.severity))
                .collect(),
            remembers_it: live.remembers(&current.signal_id),
            is_common,
            case_state: live.case_state(),
            case: live.case.map_or(0, |case| case.number.0),
        };
        self.current_mut()?.last_look = Some(Look {
            group,
            seen,
            limits,
        });
        Ok(reply)
    }

    async fn ask(&self, group: u32) -> Result<ScoringReply> {
        let current = self.current()?;
        let id = current.group(group)?;
        let signal_id = &current.signal_id;
        Ok(match self.store().is_member(id, signal_id).await? {
            true => ScoringReply::IsMember,
            false => ScoringReply::IsNoMember,
        })
    }

    async fn keep(&self, group: u32) -> Result<()> {
        let current = self.current()?;
        let id = current.group(group)?;
        let Look { seen, limits, .. } = current.last_look(group)?;
        for signal_id in seen.live.dropped_by_next(*limits) {
            self.store().add_member(id, &signal_id).await?;
        }
        Ok(())
    }

    async fn add(
        &self,
        group: u32,
        counts: SeverityCounts,
        place: u64,
        opens_case: bool,
    ) -> Result<()> {
        let current = self.current()?;
        let id = current.group(group)?;
        let Look { seen, limits, .. } = current.last_look(group)?;
        let mut live = seen.live.clone();
        live.counts = counts;
        let added = SevereSignal {
            signal_id: current.signal_id.clone(),
            severity: current.severity,
        };
        let place = usize::try_from(place).map_err(|_| ServiceError::Unknown)?;
        live.add(added, place, *limits);
        if opens_case {
            live.case = Some(self.new_case(id));
        }
        Ok(self.store().replace(id, seen, &live).await?)
    }

    async fn open(&self, group: u32) -> Result<()> {
        let current = self.current()?;
        let id = current.group(group)?;
        let seen = &current.last_look(group)?.seen;
        let mut live = seen.live.clone();
        live.case = Some(self.new_case(id));
        Ok(self.store().replace(id, seen, &live).await?)
    }

    fn new_case(&self, group: &GroupId) -> LiveCase {
        let now = self.scorer.clock.now().unix_ms().unwrap_or(0);
        LiveCase {
            number: CaseNumber::new(now, group),
            is_settled: false,
        }
    }

    async fn join(&self, group: u32) -> Result<()> {
        let current = self.current()?;
        let id = current.group(group)?;
        let signal_id = &current.signal_id;
        Ok(self.store().add_member(id, signal_id).await?)
    }

    async fn review(&self, group: u32, score: u8) -> Result<()> {
        let current = self.current()?;
        let id = current.group(group)?;
        let trace_id = &current.trace_id;
        let limit = self.scorer.investigate_at;
        let review = not_reviewed(id, trace_id, score, limit, self.scorer.clock.now());
        send(&*self.scorer.reviews, &review).await?;
        Ok(ask_for_review(&*self.scorer.kv, id, trace_id).await?)
    }

    async fn list_members(&mut self, group: u32) -> Result<ScoringReply> {
        let count = match self.current()?.members.get(&group) {
            Some(members) => members.len(),
            None => {
                let members = self.store().members(self.current()?.group(group)?).await?;
                let count = members.len();
                self.current_mut()?.members.insert(group, members);
                count
            }
        };
        let count = u32::try_from(count).map_err(|_| ServiceError::Unknown)?;
        Ok(ScoringReply::MemberCount(count))
    }

    async fn find_cases(&self, group: u32, signal: u32) -> Result<ScoringReply> {
        let signal_id = self.current()?.member(group, signal)?;
        let groups = self.store().groups_of(signal_id).await?;
        let cases = self.store().cases_of(&groups).await?;
        let numbers = cases.into_iter().map(|case| case.0).collect();
        Ok(ScoringReply::Cases(numbers))
    }

    async fn file(&self, group: u32, signal: u32) -> Result<()> {
        let current = self.current()?;
        let signal_ids = vec![current.member(group, signal)?.clone()];
        let case = current.case(group)?;
        self.write_history(case, CaseChange::SignalsAdded, signal_ids, None)
            .await
    }

    async fn find_parent(&self, case: CaseNumber) -> Result<ScoringReply> {
        let parent = self.store().parent(case).await?;
        Ok(parent.map_or(ScoringReply::HasNoParent, |parent| {
            ScoringReply::HasParent(parent.0)
        }))
    }

    /// The history comes first, so that no merge is missing there if this process stops. If another worker
    /// merges the case into a third one, the program goes on until all three are one. So it is true either way.
    async fn merge(&self, case: CaseNumber, parent: CaseNumber) -> Result<ScoringReply> {
        self.write_history(case, CaseChange::Merged, Vec::new(), Some(parent))
            .await?;
        let parent = self.store().merge(case, parent).await?;
        Ok(ScoringReply::HasParent(parent.0))
    }

    async fn settle(&self, group: u32) -> Result<()> {
        let current = self.current()?;
        let id = current.group(group)?;
        let case = current.case(group)?;
        self.write_history(case, CaseChange::Opened, Vec::new(), None)
            .await?;
        // The members were connected one by one since the last look, so the group can have changed.
        let seen = self.store().look(id).await?;
        let mut live = seen.live.clone();
        live.case = Some(LiveCase {
            number: case,
            is_settled: true,
        });
        Ok(self.store().replace(id, &seen, &live).await?)
    }

    async fn tell(&mut self, group: u32, root: CaseNumber, score: u8) -> Result<()> {
        let current = self.current()?;
        let (id, live) = (current.group(group)?, &current.last_look(group)?.seen.live);
        let request = case_request(root, id, live, score, &current.trace_id);
        send(&*self.scorer.case_requests, &request).await?;
        self.current_mut()?.cases += 1;
        Ok(())
    }

    async fn count(&self) -> Result<()> {
        let current = self.current()?;
        let signal = current.new_signal.as_ref();
        match signal.and_then(|signal| stat(signal, current.cases)) {
            Some(stat) => Ok(send(&*self.scorer.stats, &stat).await?),
            None => Ok(()),
        }
    }

    async fn write_history(
        &self,
        case: CaseNumber,
        change: CaseChange,
        signal_ids: Vec<Sha256>,
        merged_into: Option<CaseNumber>,
    ) -> Result<()> {
        let trace_id = &self.current()?.trace_id;
        let now = self.scorer.clock.now();
        let row = case_history(case, change, signal_ids, merged_into, trace_id, now);
        Ok(send(&*self.scorer.case_history, &row).await?)
    }

    fn store(&self) -> GroupStore<'_> {
        GroupStore(&*self.scorer.kv)
    }

    fn current(&self) -> Result<&Current> {
        self.current.as_ref().ok_or(ServiceError::Unknown)
    }

    fn current_mut(&mut self) -> Result<&mut Current> {
        self.current.as_mut().ok_or(ServiceError::Unknown)
    }
}

impl Current {
    fn group(&self, place: u32) -> Result<&GroupId> {
        self.groups.get(place as usize).ok_or(ServiceError::Unknown)
    }

    fn last_look(&self, group: u32) -> Result<&Look> {
        let look = self.last_look.as_ref();
        look.filter(|look| look.group == group)
            .ok_or(ServiceError::Unknown)
    }

    fn case(&self, group: u32) -> Result<CaseNumber> {
        let case = self.last_look(group)?.seen.live.case;
        Ok(case.ok_or(ServiceError::Unknown)?.number)
    }

    fn member(&self, group: u32, signal: u32) -> Result<&Sha256> {
        if signal == OWN_SIGNAL {
            return Ok(&self.signal_id);
        }
        let members = self.members.get(&group);
        members
            .and_then(|members| members.get(signal as usize - 1))
            .ok_or(ServiceError::Unknown)
    }
}
