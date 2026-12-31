//! How a parser goes live: checks, the decision of the proved program V5, and the change of the active
//! parser. Older versions stay, so that a person can go back.

mod comparison;
mod left_out;
mod parser_tests;
mod raw_files;
mod trial;
mod versions;

use std::num::NonZeroU64;
use std::ops::Range;
use std::sync::Arc;

use serde::Serialize;
use siem_contracts::decisions::{
    CheckResult, DecisionProgram, ParserPromotion, Parsing, ProgramFailure, PromotionDecision,
    PromotionFacts, StageProgram,
};
use siem_contracts::identity::sha256;
use siem_contracts::interfaces::{BlobStore, Clock, Kv, Queue};
use siem_contracts::settings::{all_records, find_with_version};
use siem_contracts::{
    ActiveParser, ErrorKind, EventSettings, Id, InterfaceError, NonEmptyText, ParserTest,
    RawObjectRef, SourceId, kv_keys,
};

use crate::event_settings::AllEventSettings;
use crate::parse_services::version_1;
use crate::sandbox::Sandbox;
use crate::worker::ParserVersion;

use comparison::Comparison;
use parser_tests::{add_tests, failed_tests};
use raw_files::{newest_raw_files, raw_files_since, unread_raw_files};
use trial::try_on_raw_files;
use versions::activate;

pub(crate) use parser_tests::{expect_what_it_reads, sample};
pub use parser_tests::{parser_tests, test_from_sample};
pub use versions::versions;

/// The new parser must do at least as well on so many of the newest raw files.
const RECENT_RAW_FILES: usize = 20;

const COMPILES: &str = "compiles";
const OLD_TESTS: &str = "old tests";
const NEW_TESTS: &str = "new tests";
const READS_SOMETHING: &str = "reads something";
const NO_SILENT_LOSS: &str = "no silent loss";
const NOTHING_LEFT_OUT: &str = "nothing left out";
const RECENT_RECORDS: &str = "recent records";
const EVENT_COUNTS: &str = "event counts";
const FIELDS: &str = "fields";

/// V5 refuses a parser if one of these has no result.
const REQUIRED_CHECKS: [&str; 9] = [
    COMPILES,
    OLD_TESTS,
    NEW_TESTS,
    READS_SOMETHING,
    NO_SILENT_LOSS,
    NOTHING_LEFT_OUT,
    RECENT_RECORDS,
    EVENT_COUNTS,
    FIELDS,
];

pub struct ParserPromoter {
    pub kv: Arc<dyn Kv>,
    pub blobs: Arc<dyn BlobStore>,
    pub clock: Arc<dyn Clock>,
    /// Receives raw files that a new parser should read again. Read by the parse worker.
    pub announcements: Arc<dyn Queue>,
    /// Unpacks raw files, and sees to it that every record is accounted for.
    pub parse_worker: Arc<dyn StageProgram<Parsing>>,
    pub program: Arc<dyn DecisionProgram<ParserPromotion>>,
    pub sandbox: Sandbox,
}

/// A parser that is not live yet.
#[derive(Clone, Debug)]
pub struct Candidate {
    pub source_id: SourceId,
    pub program: NonEmptyText,
    /// They are kept if the parser is promoted, and every later parser must pass them too.
    pub new_tests: Vec<ParserTest>,
    /// People see that, and can go back.
    pub written_by_ai: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct CheckReport {
    pub check: &'static str,
    pub passed: bool,
    /// For a person.
    pub details: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct PromotionReport {
    pub checks: Vec<CheckReport>,
    /// None if the parser was refused.
    pub promotion_seq: Option<NonZeroU64>,
}

#[derive(Debug, thiserror::Error)]
pub enum PromotionError {
    #[error(transparent)]
    Interface(#[from] InterfaceError),
    #[error("alarm: the decision about a parser failed, so it was not promoted: {0}")]
    Program(#[from] ProgramFailure),
}

type Stored = Option<(ActiveParser, String)>;

impl ParserPromoter {
    /// Changes nothing.
    pub async fn check(&self, candidate: &Candidate) -> Result<Vec<CheckReport>, PromotionError> {
        let active = self.active(&candidate.source_id).await?;
        self.check_against(candidate, &active).await
    }

    /// Fails with a conflict if somebody else changed the parser during the checks.
    /// `promoted_by` is the person who wants it, if there is one.
    pub async fn promote(
        &self,
        candidate: &Candidate,
        promoted_by: Option<&NonEmptyText>,
    ) -> Result<PromotionReport, PromotionError> {
        let active = self.active(&candidate.source_id).await?;
        let checks = self.check_against(candidate, &active).await?;
        let results = checks.iter().map(|report| CheckResult {
            check: report.check.to_owned(),
            passed: report.passed,
        });
        let facts = PromotionFacts {
            last_promotion_seq: last_promotion_seq(&active),
            required_checks: REQUIRED_CHECKS.map(str::to_owned).into(),
            results: results.collect(),
        };
        let promotion_seq = match self.program.ask(&facts).await? {
            PromotionDecision::Promote { promotion_seq } => NonZeroU64::new(promotion_seq),
            PromotionDecision::Refuse => None,
        };
        if let Some(promotion_seq) = promotion_seq {
            // Before the parser goes live. The other order could lose a test.
            add_tests(&*self.kv, &candidate.new_tests).await?;
            let mut parser = self.version_of(candidate, promotion_seq).await?;
            parser.promoted_by = promoted_by.cloned();
            activate(&*self.kv, active.as_ref(), &parser).await?;
        }
        Ok(PromotionReport {
            checks,
            promotion_seq,
        })
    }

    /// Makes an older version active again, under a new number. It passed its checks when it was promoted.
    pub async fn roll_back(
        &self,
        source_id: &SourceId,
        to: NonZeroU64,
        person: &NonEmptyText,
    ) -> Result<NonZeroU64, PromotionError> {
        let active = self.active(source_id).await?;
        let versions = versions(&*self.kv, source_id).await?;
        let old = versions.into_iter().find(|it| it.promotion_seq == to);
        let old = old.ok_or_else(|| {
            let message = format!("{} has no parser version {to}", source_id.as_str());
            InterfaceError::new(ErrorKind::NotFound, message)
        })?;
        let promotion_seq = next_promotion_seq(&active)?;
        let parser = ActiveParser {
            promotion_seq,
            settings: self.settings_of(source_id).await?,
            only_settings_changed: None,
            promoted_at: Some(self.clock.now()),
            promoted_by: Some(person.clone()),
            restores: Some(to),
            ..old
        };
        activate(&*self.kv, active.as_ref(), &parser).await?;
        Ok(promotion_seq)
    }

    /// Gives each source a new version if its settings are not those of the active one any more. The program stays the
    /// same. What failed under the old settings is unread by an older version then, so the repairer reads it again.
    /// Returns how many sources got one.
    pub async fn apply_settings(&self) -> Result<usize, InterfaceError> {
        let all = AllEventSettings::load(&*self.kv).await?;
        let active_parsers: Vec<ActiveParser> =
            all_records(&*self.kv, kv_keys::ACTIVE_PARSERS).await?;
        let mut changed = 0;
        for parser in active_parsers {
            let settings = all.of(&parser.source_id);
            if settings != parser.settings {
                changed += usize::from(self.change_settings(&parser, settings).await?);
            }
        }
        Ok(changed)
    }

    /// Returns false if the parser is not active any more. Its successor may have the new settings already, and if not,
    /// the next look finds that out.
    async fn change_settings(
        &self,
        parser: &ActiveParser,
        settings: EventSettings,
    ) -> Result<bool, InterfaceError> {
        let active = self.active(&parser.source_id).await?;
        if last_promotion_seq(&active) != parser.promotion_seq.get() {
            return Ok(false);
        }
        let with_settings = ActiveParser {
            promotion_seq: next_promotion_seq(&active)?,
            promoted_at: Some(self.clock.now()),
            restores: None,
            settings,
            only_settings_changed: Some(true),
            // The history of the settings says who changed them.
            promoted_by: None,
            ..parser.clone()
        };
        match activate(&*self.kv, active.as_ref(), &with_settings).await {
            Err(error) if error.kind == ErrorKind::Conflict => Ok(false),
            activated => activated.map(|()| true),
        }
    }

    /// Those that a new version would have.
    pub(crate) async fn settings_of(
        &self,
        source_id: &SourceId,
    ) -> Result<EventSettings, InterfaceError> {
        Ok(AllEventSettings::load(&*self.kv).await?.of(source_id))
    }

    async fn version_of(
        &self,
        candidate: &Candidate,
        promotion_seq: NonZeroU64,
    ) -> Result<ActiveParser, InterfaceError> {
        let settings = self.settings_of(&candidate.source_id).await?;
        Ok(candidate.version(promotion_seq, self.clock.now(), settings))
    }

    /// Lets the active parser read the raw files of the last days again. Returns how many there are.
    pub async fn replay(&self, source_id: &SourceId, days: u32) -> Result<usize, PromotionError> {
        let raw_files = raw_files_since(&*self.kv, source_id, &self.clock.now(), days).await?;
        Ok(self.announce_again(raw_files).await?)
    }

    /// Lets the active parser read again what a parser of these versions could not read. Returns how many raw files
    /// there are.
    pub(crate) async fn replay_unread(
        &self,
        source_id: &SourceId,
        versions: Range<u64>,
    ) -> Result<usize, InterfaceError> {
        let raw_files = unread_raw_files(&*self.kv, source_id, versions).await?;
        self.announce_again(raw_files).await
    }

    async fn announce_again(&self, raw_files: Vec<RawObjectRef>) -> Result<usize, InterfaceError> {
        let count = raw_files.len();
        for mut reference in raw_files {
            reference.is_replay = Some(true);
            let message = serde_json::to_string(&reference).expect("a reference is valid JSON");
            self.announcements.send(&message).await?;
        }
        Ok(count)
    }

    async fn active(&self, source_id: &SourceId) -> Result<Stored, InterfaceError> {
        find_with_version(&*self.kv, &kv_keys::active_parser(source_id)).await
    }

    async fn check_against(
        &self,
        candidate: &Candidate,
        active: &Stored,
    ) -> Result<Vec<CheckReport>, PromotionError> {
        let parser = match self.sandbox.compile(&candidate.program).await? {
            Ok(parser) => parser,
            Err(details) => return Ok(vec![report(COMPILES, false, details)]),
        };
        let mut checks = vec![report(COMPILES, true, "it compiles")];
        let mut tested_records = 0;
        let old_tests = parser_tests(&*self.kv, &candidate.source_id).await?;
        for (check, tests) in [
            (OLD_TESTS, old_tests),
            (NEW_TESTS, candidate.new_tests.clone()),
        ] {
            let count = tests.len();
            let with_events = tests.iter().filter(|test| !test.expected_events.is_empty());
            tested_records += with_events.count() as u64;
            let failed = failed_tests(&parser, &tests).await?;
            let details = match failed.first() {
                None => format!("{count} passed"),
                Some(first) => format!("{} of {count} failed. {first}", failed.len()),
            };
            checks.push(report(check, failed.is_empty(), details));
        }
        let (is_complete, comparison) = self.try_on_recent_records(candidate, active).await?;
        checks.push(reads_something(tested_records, comparison.parsed()));
        checks.push(comparison.no_silent_loss(is_complete));
        checks.push(comparison.nothing_left_out(candidate.written_by_ai));
        checks.push(comparison.recent_records());
        checks.push(comparison.event_counts());
        checks.push(comparison.fields());
        Ok(checks)
    }

    /// Also returns whether every record became events or a failure.
    async fn try_on_recent_records(
        &self,
        candidate: &Candidate,
        active: &Stored,
    ) -> Result<(bool, Comparison), PromotionError> {
        let source_id = &candidate.source_id;
        let now = self.clock.now();
        let raw_files = newest_raw_files(&*self.kv, source_id, &now, RECENT_RAW_FILES).await?;
        let old = match active {
            Some((active, _)) => ParserVersion::compile(&self.sandbox, active).await?,
            None => ParserVersion::none(self.settings_of(source_id).await?),
        };
        // It has no number yet, and nothing keeps these events.
        let new = self.version_of(candidate, NonZeroU64::MAX).await?;
        let new = ParserVersion::compile(&self.sandbox, &new).await?;
        Ok(try_on_raw_files(
            &*self.parse_worker,
            &*self.blobs,
            &raw_files,
            (Arc::new(old), Arc::new(new)),
            &candidate.program,
        )
        .await)
    }
}

impl Candidate {
    fn version(
        &self,
        promotion_seq: NonZeroU64,
        promoted_at: siem_contracts::Timestamp,
        settings: EventSettings,
    ) -> ActiveParser {
        let digest = sha256(self.program.as_bytes());
        let parser_id = format!("{}-{}", self.source_id.as_str(), &digest[..12]);
        ActiveParser {
            schema_version: version_1(),
            source_id: self.source_id.clone(),
            parser_id: Id::try_from(parser_id).expect("a source ID, a hyphen and hex digits"),
            promotion_seq,
            program: self.program.clone(),
            promoted_at: Some(promoted_at),
            settings,
            only_settings_changed: None,
            promoted_by: None,
            restores: None,
            written_by_ai: self.written_by_ai.then_some(true),
        }
    }
}

/// All other checks pass if there is nothing to check a parser with.
fn reads_something(tested_records: u64, recent_records: u64) -> CheckReport {
    let passed = tested_records + recent_records > 0;
    let details = match passed {
        true => format!("{tested_records} records in tests and {recent_records} recent ones"),
        false => "no test and no recent record gives an event. Add a sample log".to_owned(),
    };
    report(READS_SOMETHING, passed, details)
}

fn next_promotion_seq(active: &Stored) -> Result<NonZeroU64, InterfaceError> {
    let next = last_promotion_seq(active).checked_add(1);
    next.and_then(NonZeroU64::new)
        .ok_or_else(|| InterfaceError::new(ErrorKind::Permanent, "no promotion number is left"))
}

fn last_promotion_seq(active: &Stored) -> u64 {
    active
        .as_ref()
        .map_or(0, |(parser, _)| parser.promotion_seq.get())
}

fn report(check: &'static str, passed: bool, details: impl Into<String>) -> CheckReport {
    CheckReport {
        check,
        passed,
        details: details.into(),
    }
}
