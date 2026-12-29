//! What Scoring tells other stages.

use siem_contracts::{
    CaseChange, CaseHistory, CaseRequest, Entity, GroupModelResult, GroupReview, Id, NonEmptyText,
    Priority, Result, SchemaVersion, Sha256, Signal, Stage, StageStat, TimeWindow, Timestamp,
    TraceId,
};

use siem_contracts::checked::Bounded;
use siem_contracts::interfaces::Queue;

use siem_contracts::decisions::SeverityCounts;

use crate::case::CaseNumber;
use crate::group::{GroupId, LiveGroup};

const HIGH_PRIORITY_AT: u8 = 80;

/// Says that nobody looked into the group so far.
pub(crate) fn not_reviewed(
    group: &GroupId,
    trace_id: &TraceId,
    score: u8,
    investigate_at: u8,
    now: Timestamp,
) -> GroupReview {
    let reason = format!(
        "No model has reviewed this group since its last signal. Its score is below {investigate_at}."
    );
    group_review(
        group,
        trace_id,
        score,
        GroupModelResult::NotRun,
        reason,
        now,
    )
}

/// `reason` must not be empty.
pub(crate) fn group_review(
    group: &GroupId,
    trace_id: &TraceId,
    score: u8,
    model_result: GroupModelResult,
    reason: String,
    now: Timestamp,
) -> GroupReview {
    GroupReview {
        schema_version: version_1(),
        trace_id: trace_id.clone(),
        entity_type: group.entity_type.clone(),
        entity_value: group.entity_value.clone(),
        window_start: group.window_start.clone(),
        reviewed_at: now,
        math_score: to_score(score),
        model_result,
        reason: to_text(reason),
    }
}

/// `merged_into` is only for the change with that name.
pub(crate) fn case_history(
    case: CaseNumber,
    change: CaseChange,
    signal_ids: Vec<Sha256>,
    merged_into: Option<CaseNumber>,
    trace_id: &TraceId,
    now: Timestamp,
) -> CaseHistory {
    CaseHistory {
        schema_version: version_1(),
        trace_id: trace_id.clone(),
        case_id: case.id(),
        changed_at: now,
        change,
        signal_ids,
        actor: to_text("scoring".to_owned()),
        merged_into_case_id: merged_into.map(CaseNumber::id),
        verdict_label: None,
        note: None,
    }
}

/// Names the signals that the group remembers. The history of the case has all of them.
pub(crate) fn case_request(
    root: CaseNumber,
    group: &GroupId,
    live: &LiveGroup,
    score: u8,
    trace_id: &TraceId,
) -> CaseRequest {
    let SeverityCounts {
        informational,
        low,
        medium,
        high,
        critical,
    } = live.counts;
    let counts = [
        (critical, "critical"),
        (high, "high"),
        (medium, "medium"),
        (low, "low"),
        (informational, "informational"),
    ];
    let counts = counts.iter().filter(|(count, _)| *count > 0);
    let counts: Vec<String> = counts
        .map(|(count, severity)| format!("{count} {severity}"))
        .collect();
    let reason = format!(
        "Signals about {} {}: {}",
        group.entity_type.as_str(),
        group.entity_value.as_str(),
        counts.join(", ")
    );
    CaseRequest {
        schema_version: version_1(),
        trace_id: trace_id.clone(),
        case_id: root.id(),
        signal_ids: live
            .signal_ids()
            .try_into()
            .expect("a group with a case has a signal"),
        entities: vec![Entity {
            type_: group.entity_type.clone(),
            value: group.entity_value.clone(),
        }],
        score: to_score(score),
        reason: to_text(reason),
        priority: match score >= HIGH_PRIORITY_AT {
            true => Priority::High,
            false => Priority::Normal,
        },
    }
}

/// None if the time of the signal is not one.
pub(crate) fn stat(signal: &Signal, cases: u64) -> Option<StageStat> {
    let time = signal.event_time.unix_ms().ok()?;
    Some(StageStat {
        schema_version: version_1(),
        trace_id: signal.trace_id.clone(),
        stat_id: Id::try_from(signal.signal_id.as_str()).expect("hexadecimal digits"),
        stage: Stage::Score,
        source_id: signal.source_id.clone(),
        window: TimeWindow {
            start: signal.event_time.clone(),
            end: Timestamp::from_unix_ms(time + 1).ok()?,
        },
        records_in: 1,
        records_out: cases,
        failures: 0,
        skipped: 0,
        bytes: 0,
    })
}

pub(crate) fn version_1() -> SchemaVersion {
    SchemaVersion::try_from(1).expect("version 1 exists")
}

fn to_score(score: u8) -> Bounded<0, 100> {
    Bounded::try_from(u64::from(score)).expect("the program gives at most 100")
}

fn to_text(text: String) -> NonEmptyText {
    NonEmptyText::try_from(text).expect("it is not empty")
}

pub(crate) async fn send(queue: &dyn Queue, record: &impl serde::Serialize) -> Result<()> {
    let message = serde_json::to_string(record).expect("contract records are valid JSON");
    queue.send(&message).await
}
