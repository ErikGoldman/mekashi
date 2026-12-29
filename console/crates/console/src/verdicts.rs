use score::{ScoreReader, case_status};
use serde::Deserialize;
use siem_contracts::interfaces::{Clock, Kv, Queue};
use siem_contracts::{
    ErrorKind, Id, InterfaceError, NonEmptyText, Result, SchemaVersion, TraceId, Verdict,
    VerdictLabel,
};
use uuid::Uuid;

/// What a person decides about a case.
#[derive(Clone, Debug, Deserialize)]
pub struct Judgment {
    pub label: VerdictLabel,
    pub note: String,
    /// The number of changes in the status that the person saw.
    pub changes_seen: u64,
}

/// Sends the verdict of a person to Scoring, which closes the case. It is a conflict if the case has changed since
/// the person saw it, so that the person looks again. Scoring checks that once more.
pub async fn give_verdict(
    kv: &dyn Kv,
    verdicts: &dyn Queue,
    clock: &dyn Clock,
    user: NonEmptyText,
    case_id: Id,
    judgment: Judgment,
) -> Result<()> {
    if ScoreReader(kv).root(&case_id).await? != case_id {
        return Err(conflict("The case is part of another one now"));
    }
    let status = case_status(kv, &case_id).await?;
    let status =
        status.ok_or_else(|| InterfaceError::new(ErrorKind::NotFound, case_id.as_str()))?;
    if status.changes != judgment.changes_seen {
        return Err(conflict(
            "The case has new signals. Look at it again before you decide",
        ));
    }
    let verdict = Verdict {
        schema_version: SchemaVersion::try_from(1).expect("version 1 exists"),
        trace_id: TraceId::try_from(Uuid::new_v4().simple().to_string()).expect("hex digits"),
        case_id,
        user,
        decided_at: clock.now(),
        label: judgment.label,
        note: judgment.note,
        changes_seen: judgment.changes_seen,
    };
    let message = serde_json::to_string(&verdict).expect("contract records are valid JSON");
    verdicts.send(&message).await
}

fn conflict(message: &str) -> InterfaceError {
    InterfaceError::new(ErrorKind::Conflict, message)
}
