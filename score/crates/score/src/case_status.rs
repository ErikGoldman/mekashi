use std::collections::BTreeSet;
use std::sync::Arc;

use serde::{Deserialize, Serialize};
use siem_contracts::decisions::{
    CaseDecision, CaseEvent, CaseFacts, CaseStatusRule, DecisionProgram, ProgramFailure,
};
use siem_contracts::interfaces::{Clock, Kv, KvKey, Queue};
use siem_contracts::settings::{find_record, find_with_version};
use siem_contracts::{CaseChange, CaseHistory, CaseRequest, Id, InterfaceError, Sha256, Verdict};

use crate::records::{send, version_1};

/// So the record stays below the limit of the KV store. A signal that is not listed counts as a new one each time,
/// which can only open the case.
const MAX_LISTED_SIGNALS: usize = 4_000;

/// Knows which cases are closed.
///
/// The proved program V34 decides that. Only a verdict closes a case, and only if the case has not changed since
/// the person saw it. New signals open it again. `core/case_status` proves that a person saw every signal of a closed
/// case. That needs each write here to fail if the record has changed since it was read.
#[derive(Clone)]
pub struct CaseStatuses {
    pub kv: Arc<dyn Kv>,
    /// Receives a [`CaseHistory`] for each change that is not Scoring's own. Read by Storage.
    pub case_history: Arc<dyn Queue>,
    pub clock: Arc<dyn Clock>,
    pub program: Arc<dyn DecisionProgram<CaseStatusRule>>,
}

/// What is known about a case, apart from its groups.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CaseStatus {
    pub is_closed: bool,
    /// How often the case has got new signals. A verdict names the number that the person saw.
    pub changes: u64,
    signal_ids: Vec<Sha256>,
    /// The newest one.
    pub verdict: Option<Verdict>,
    /// Changes that Storage has not got for sure.
    unfiled: Vec<CaseHistory>,
}

#[derive(Debug, thiserror::Error)]
pub enum CaseStatusError {
    #[error(transparent)]
    Interface(#[from] InterfaceError),
    #[error(transparent)]
    Program(#[from] ProgramFailure),
}

/// None if Scoring has not named a signal of the case yet.
pub async fn case_status(kv: &dyn Kv, case_id: &Id) -> Result<Option<CaseStatus>, InterfaceError> {
    find_record(kv, &key(case_id)).await
}

impl CaseStatus {
    /// The signals that Scoring has named so far, or the first ones if there are thousands.
    pub fn signal_ids(&self) -> &[Sha256] {
        &self.signal_ids
    }
}

impl CaseStatuses {
    /// Opens the case if it is closed and the request names a new signal.
    pub async fn note_signals(&self, request: &CaseRequest) -> Result<(), CaseStatusError> {
        let mut seen = self.look(&request.case_id).await?;
        let status = &mut seen.status;
        let known: BTreeSet<&Sha256> = status.signal_ids.iter().collect();
        let named = request.signal_ids.iter();
        let new: Vec<Sha256> = named.filter(|id| !known.contains(id)).cloned().collect();
        let event = CaseEvent::Named {
            new_signals: new.len() as u64,
        };
        if let CaseDecision::Open { changes } = self.decide(status, event).await? {
            status.changes = changes;
            if status.is_closed {
                status.is_closed = false;
                status.unfiled.push(CaseHistory {
                    schema_version: version_1(),
                    trace_id: request.trace_id.clone(),
                    case_id: request.case_id.clone(),
                    changed_at: self.clock.now(),
                    change: CaseChange::Reopened,
                    signal_ids: new.clone(),
                    actor: "scoring".parse().expect("it is not empty"),
                    merged_into_case_id: None,
                    verdict_label: None,
                    note: None,
                });
            }
            status.signal_ids.extend(new);
            status.signal_ids.truncate(MAX_LISTED_SIGNALS);
            seen = self.write(&request.case_id, seen).await?;
        }
        self.file(&request.case_id, seen).await
    }

    /// Closes the case, unless it has changed since the person saw it. The verdict is kept either way.
    pub async fn judge(&self, verdict: &Verdict) -> Result<(), CaseStatusError> {
        let mut seen = self.look(&verdict.case_id).await?;
        let status = &mut seen.status;
        let event = CaseEvent::Judged {
            changes_seen: verdict.changes_seen,
        };
        let decision = self.decide(status, event).await?;
        status
            .unfiled
            .push(change(verdict, CaseChange::VerdictRecorded));
        if decision == CaseDecision::Close && !status.is_closed {
            status.is_closed = true;
            status.unfiled.push(change(verdict, CaseChange::Closed));
        }
        let newest = status.verdict.as_ref();
        if newest.is_none_or(|newest| newest.decided_at < verdict.decided_at) {
            status.verdict = Some(verdict.clone());
        }
        let seen = self.write(&verdict.case_id, seen).await?;
        self.file(&verdict.case_id, seen).await
    }

    async fn decide(
        &self,
        status: &CaseStatus,
        event: CaseEvent,
    ) -> Result<CaseDecision, CaseStatusError> {
        let facts = CaseFacts {
            changes: status.changes,
            event,
        };
        Ok(self.program.ask(&facts).await?)
    }

    async fn look(&self, case_id: &Id) -> Result<SeenStatus, InterfaceError> {
        let found = find_with_version(&*self.kv, &key(case_id)).await?;
        Ok(match found {
            Some((status, version)) => SeenStatus {
                status,
                version: Some(version),
            },
            None => SeenStatus::default(),
        })
    }

    async fn write(&self, case_id: &Id, seen: SeenStatus) -> Result<SeenStatus, InterfaceError> {
        let key = key(case_id);
        let value = serde_json::to_string(&seen.status).expect("a status is valid JSON");
        let version = match &seen.version {
            Some(version) => {
                let written = self.kv.compare_and_set(&key, version, &value, None);
                written.await?
            }
            None => self.kv.put_if_absent(&key, &value, None).await?,
        };
        Ok(SeenStatus {
            version: Some(version),
            ..seen
        })
    }

    /// If it stops halfway, the next message about the case sends the changes once more, and Storage drops the
    /// copies. The message that caused them is not finished before that.
    async fn file(&self, case_id: &Id, mut seen: SeenStatus) -> Result<(), CaseStatusError> {
        if seen.status.unfiled.is_empty() {
            return Ok(());
        }
        for change in std::mem::take(&mut seen.status.unfiled) {
            send(&*self.case_history, &change).await?;
        }
        self.write(case_id, seen).await?;
        Ok(())
    }
}

#[derive(Default)]
struct SeenStatus {
    status: CaseStatus,
    /// None if there was no record.
    version: Option<String>,
}

fn change(verdict: &Verdict, change: CaseChange) -> CaseHistory {
    CaseHistory {
        schema_version: version_1(),
        trace_id: verdict.trace_id.clone(),
        case_id: verdict.case_id.clone(),
        changed_at: verdict.decided_at.clone(),
        change,
        signal_ids: Vec::new(),
        actor: verdict.user.clone(),
        merged_into_case_id: None,
        verdict_label: Some(verdict.label),
        note: Some(verdict.note.clone()),
    }
}

fn key(case_id: &Id) -> KvKey {
    KvKey {
        partition: "case_status".into(),
        sort: case_id.to_string(),
    }
}
