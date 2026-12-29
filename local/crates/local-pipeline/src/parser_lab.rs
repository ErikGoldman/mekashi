//! Lets a person try, promote and take back parsers on the page.

use std::num::NonZeroU64;
use std::path::PathBuf;

use parsers::{
    Candidate, ParserPromoter, PromotionError, Sandbox, UnreadLogs, parser_tests, test_from_sample,
    unread_logs_of, versions,
};
use serde::Deserialize;
use serde_json::{Value, json};
use siem_contracts::decisions::SourceCondition;
use siem_contracts::interfaces::{Clock, Kv};
use siem_contracts::{NonEmptyText, SourceId};

use local_adapters::SystemClock;

/// `executable` is this program. It has a command for the sandbox.
pub fn parser_sandbox(executable: PathBuf) -> Sandbox {
    Sandbox::new(executable, vec!["parser-sandbox".to_owned()])
}

#[derive(Deserialize)]
pub struct NewParser {
    program: NonEmptyText,
    /// A log. What the program makes of it becomes a test for all later parsers.
    sample: Option<NonEmptyText>,
}

#[derive(Deserialize)]
pub struct RollBack {
    to: NonZeroU64,
}

#[derive(Deserialize)]
pub struct Replay {
    days: u32,
}

#[derive(Debug, thiserror::Error)]
pub enum LabError {
    #[error("The program cannot read the sample. {0}")]
    Sample(String),
    #[error(transparent)]
    Promotion(#[from] PromotionError),
}

pub async fn show(kv: &dyn Kv, source_id: &SourceId) -> Result<Value, PromotionError> {
    let versions = versions(kv, source_id).await?;
    let active_seq = versions.first().map_or(0, |it| it.promotion_seq.get());
    let unread = unread_logs_of(kv, source_id).await?;
    Ok(json!({
        "versions": versions,
        "test_count": parser_tests(kv, source_id).await?.len(),
        "unread": unread.map(|unread| show_unread(&unread, active_seq)),
    }))
}

fn show_unread(unread: &UnreadLogs, active_seq: u64) -> Value {
    let waits_for = match unread.condition(active_seq) {
        SourceCondition::Outdated => "replay",
        SourceCondition::Broken => "model",
        SourceCondition::Hopeless => "person",
    };
    let causes = unread.causes.iter().map(|cause| {
        json!({
            "error": cause.error,
            "sample_count": cause.samples.len(),
            "given_up": cause.given_up,
        })
    });
    json!({ "waits_for": waits_for, "causes": causes.collect::<Vec<_>>() })
}

/// Changes nothing.
pub async fn check(
    promoter: &ParserPromoter,
    source_id: SourceId,
    new: NewParser,
) -> Result<Value, LabError> {
    let candidate = candidate(&promoter.sandbox, source_id, new).await?;
    let checks = promoter.check(&candidate).await?;
    let events = candidate.new_tests.iter().map(|test| &test.expected_events);
    Ok(json!({ "checks": checks, "events": events.flatten().collect::<Vec<_>>() }))
}

pub async fn promote(
    promoter: &ParserPromoter,
    source_id: SourceId,
    new: NewParser,
) -> Result<Value, LabError> {
    let candidate = candidate(&promoter.sandbox, source_id, new).await?;
    Ok(json!(promoter.promote(&candidate).await?))
}

pub async fn roll_back(
    promoter: &ParserPromoter,
    source_id: &SourceId,
    request: RollBack,
) -> Result<Value, PromotionError> {
    let promotion_seq = promoter.roll_back(source_id, request.to).await?;
    Ok(json!({ "promotion_seq": promotion_seq }))
}

pub async fn replay(
    promoter: &ParserPromoter,
    source_id: &SourceId,
    request: Replay,
) -> Result<Value, PromotionError> {
    let raw_files = promoter.replay(source_id, request.days).await?;
    Ok(json!({ "raw_files": raw_files }))
}

async fn candidate(
    sandbox: &Sandbox,
    source_id: SourceId,
    new: NewParser,
) -> Result<Candidate, LabError> {
    let mut new_tests = Vec::new();
    if let Some(sample) = new.sample {
        let content_type = "text/plain".parse().expect("it is not empty");
        let (now, sample) = (SystemClock.now(), sample.as_bytes());
        let test = test_from_sample(sandbox, &new.program, &source_id, content_type, now, sample);
        let test = test.await.map_err(PromotionError::from)?;
        new_tests.push(test.map_err(LabError::Sample)?);
    }
    Ok(Candidate {
        source_id,
        program: new.program,
        new_tests,
        written_by_ai: false,
    })
}
