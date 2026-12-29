use serde::{Deserialize, Serialize};
use siem_contracts::checked::NonEmpty;
use siem_contracts::decisions::InvestigationOutcome;
use siem_contracts::interfaces::{BlobStore, Kv, KvKey};
use siem_contracts::settings::{find_record, save_record};
use siem_contracts::{
    BlobPath, CaseRequest, Confidence, ErrorKind, Id, InterfaceError, Microusd, NonEmptyText,
    QueryEvidence, Report, ReportStatus, Result, SchemaVersion, SupportedClaim, Timestamp,
};

use crate::next_step::{WrittenClaim, WrittenReport};
use crate::results::QueryResult;

/// The files of one investigation. Nothing in them ever changes.
#[derive(Clone, Debug)]
pub(crate) struct ReportFolder {
    case_id: Id,
    run: Id,
}

/// Where the newest report of a case is.
#[derive(Clone, Debug, Serialize, Deserialize)]
struct NewestReport {
    path: BlobPath,
    saved_at: Timestamp,
}

#[derive(Clone, Debug, Serialize)]
pub struct SavedReport {
    pub saved_at: Timestamp,
    pub report: Report,
}

impl ReportFolder {
    pub fn new(case_id: Id, run: Id) -> Self {
        Self { case_id, run }
    }

    pub async fn save_result(
        &self,
        blobs: &dyn BlobStore,
        number: usize,
        result: &QueryResult,
    ) -> Result<BlobPath> {
        let path = self.path(&format!("result-{number}"));
        blobs.put_new(&path, &to_json(result)).await?;
        Ok(path)
    }

    pub async fn save_report(
        &self,
        blobs: &dyn BlobStore,
        kv: &dyn Kv,
        report: &Report,
        saved_at: Timestamp,
    ) -> Result<()> {
        let path = self.path("report");
        blobs.put_new(&path, &to_json(report)).await?;
        save_record(kv, &key(&self.case_id), &NewestReport { path, saved_at }).await
    }

    fn path(&self, name: &str) -> BlobPath {
        let (case_id, run) = (self.case_id.as_str(), self.run.as_str());
        let path = format!("reports/{case_id}/{run}/{name}.json");
        path.parse().expect("IDs have only allowed characters")
    }
}

/// None if no investigation of the case has ended.
pub async fn newest_report(
    kv: &dyn Kv,
    blobs: &dyn BlobStore,
    case_id: &Id,
) -> Result<Option<SavedReport>> {
    let Some(newest) = find_record::<NewestReport>(kv, &key(case_id)).await? else {
        return Ok(None);
    };
    let report = blobs.get(&newest.path).await?;
    let report = serde_json::from_slice(&report).map_err(|error| {
        let message = format!("{} is damaged: {error}", newest.path.as_str());
        InterfaceError::new(ErrorKind::Permanent, message)
    })?;
    Ok(Some(SavedReport {
        saved_at: newest.saved_at,
        report,
    }))
}

/// `evidence` has the query of each saved result. The program has checked every number in `written`.
pub(crate) fn report(
    case: &CaseRequest,
    outcome: InvestigationOutcome,
    written: Option<&WrittenReport>,
    evidence: &[QueryEvidence],
    cost_microusd: Microusd,
) -> Option<Report> {
    let empty = Report {
        schema_version: SchemaVersion::try_from(1).expect("version 1 exists"),
        trace_id: case.trace_id.clone(),
        case_id: case.case_id.clone(),
        status: ReportStatus::Unfinished,
        root_cause: None,
        confidence: Confidence::Low,
        evidence: Vec::new(),
        next_step: "Look into the case yourself. The investigation ended without a report whose claims are \
                    supported by results."
            .parse()
            .expect("it is not empty"),
        cost_microusd,
    };
    let status = match outcome {
        InvestigationOutcome::Unfinished => return Some(empty),
        InvestigationOutcome::FoundRootCause => ReportStatus::RootCauseFound,
        InvestigationOutcome::Inconclusive => ReportStatus::Inconclusive,
    };
    let written = written?;
    let root_cause = match &written.root_cause {
        Some(cause) => Some(supported(cause, evidence)?),
        None => None,
    };
    let claims = written.evidence.iter();
    Some(Report {
        status,
        root_cause,
        confidence: written.confidence,
        evidence: claims
            .map(|claim| supported(claim, evidence))
            .collect::<Option<_>>()?,
        next_step: written.next_step.clone(),
        ..empty
    })
}

/// None if it names no result, or one that does not exist.
fn supported(written: &WrittenClaim, evidence: &[QueryEvidence]) -> Option<SupportedClaim> {
    let queries = written.results.iter();
    let queries: Option<Vec<QueryEvidence>> = queries
        .map(|number| evidence.get(usize::try_from(*number).ok()?).cloned())
        .collect();
    Some(SupportedClaim {
        claim: written.claim.clone(),
        queries: NonEmpty::try_from(queries?).ok()?,
    })
}

/// What an alert says about a report: a title, and a text.
pub(crate) fn summary(report: &Report) -> (NonEmptyText, NonEmptyText) {
    let title = match report.status {
        ReportStatus::RootCauseFound => "An investigation found a root cause",
        ReportStatus::Inconclusive => "An investigation found no root cause",
        ReportStatus::Unfinished => "An investigation did not finish",
    };
    let cause = report.root_cause.as_ref();
    let cause = cause.map_or(String::new(), |cause| {
        let confidence = report.confidence;
        format!("{} (confidence: {confidence}) ", cut(&cause.claim))
    });
    let next_step = cut(&report.next_step);
    let body = format!(
        "Case {}: {cause}Next step: {next_step}",
        report.case_id.as_str()
    );
    (
        title.parse().expect("it is not empty"),
        body.parse().expect("it is not empty"),
    )
}

const CHARACTERS_IN_ALERT: usize = 600;

fn cut(text: &str) -> String {
    text.chars().take(CHARACTERS_IN_ALERT).collect()
}

fn key(case_id: &Id) -> KvKey {
    KvKey {
        partition: "case_report".into(),
        sort: case_id.to_string(),
    }
}

fn to_json(content: &impl Serialize) -> Vec<u8> {
    serde_json::to_vec(content).expect("reports are valid JSON")
}
