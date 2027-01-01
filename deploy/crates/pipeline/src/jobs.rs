use std::fmt::Debug;
use std::str::FromStr;
use std::sync::Arc;
use std::time::Duration;

use detect::{LatenessChecker, SilenceChecker, SlowAttackFinder, VolumeChecker};
use ingest::{InboxSweeper, OwnLogSender, RawSweeper};
use investigate::{Investigator, WAITING_CASES};
use parsers::{ParserRepairer, UNREAD_LOGS};
use score::{GroupReviewer, REVIEW_REQUESTS};
use serde::Deserialize;
use siem_contracts::Result;
use siem_contracts::table_parts::{PartNumber, PerPart, name_of_part};
use storage::{DuckDbEngine, IcebergTables, LeftoverSweeper, ReplacedFileSweeper, TidyPlanner};

use crate::Seams;

const SECOND: Duration = Duration::from_secs(1);
const MINUTE: Duration = Duration::from_secs(60);
const HOUR: Duration = Duration::from_secs(60 * 60);

/// Work that no message starts. Two processes may do the same job at once, but they may pay twice for a model.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
#[serde(try_from = "String")]
pub enum Job {
    CheckSilence,
    CheckVolumes,
    CheckLateness,
    FindSlowAttacks,
    ReviewGroups,
    Investigate,
    ApplySettings,
    RepairParsers,
    TidyTables(PartNumber),
    ListOutdatedCopies,
    SweepRawFiles,
    SweepInbox,
    SweepReplacedFiles,
    SweepTables,
    SendOwnLogs,
}

impl Job {
    pub fn all() -> Vec<Self> {
        let mut all = vec![
            Self::CheckSilence,
            Self::CheckVolumes,
            Self::CheckLateness,
            Self::FindSlowAttacks,
            Self::ReviewGroups,
            Self::Investigate,
            Self::ApplySettings,
            Self::RepairParsers,
            Self::ListOutdatedCopies,
            Self::SweepRawFiles,
            Self::SweepInbox,
            Self::SweepReplacedFiles,
            Self::SweepTables,
            Self::SendOwnLogs,
        ];
        all.extend(PartNumber::all().map(Self::TidyTables));
        all
    }

    /// As a person writes it in a command, such as `check-silence` or `tidy-tables-3`.
    pub fn name(self) -> String {
        match self {
            Self::CheckSilence => "check-silence".into(),
            Self::CheckVolumes => "check-volumes".into(),
            Self::CheckLateness => "check-lateness".into(),
            Self::FindSlowAttacks => "find-slow-attacks".into(),
            Self::ReviewGroups => "review-groups".into(),
            Self::Investigate => "investigate".into(),
            Self::ApplySettings => "apply-settings".into(),
            Self::RepairParsers => "repair-parsers".into(),
            Self::TidyTables(part) => name_of_part("tidy-tables", '-', part),
            Self::ListOutdatedCopies => "list-outdated-copies".into(),
            Self::SweepRawFiles => "sweep-raw-files".into(),
            Self::SweepInbox => "sweep-inbox".into(),
            Self::SweepReplacedFiles => "sweep-replaced-files".into(),
            Self::SweepTables => "sweep-tables".into(),
            Self::SendOwnLogs => "send-own-logs".into(),
        }
    }

    /// From the end of one run to the start of the next.
    pub fn interval(self) -> Duration {
        match self {
            Self::ReviewGroups
            | Self::Investigate
            | Self::ApplySettings
            | Self::RepairParsers
            | Self::SendOwnLogs => 5 * SECOND,
            // A query reads a file without the index until then.
            Self::TidyTables(_) => 10 * SECOND,
            Self::CheckSilence => 30 * SECOND,
            Self::CheckVolumes => 10 * MINUTE,
            Self::CheckLateness
            | Self::ListOutdatedCopies
            | Self::SweepRawFiles
            | Self::SweepInbox => HOUR,
            // Its query reads a month of signals.
            Self::FindSlowAttacks => 24 * HOUR,
            // Its files wait for whole days.
            Self::SweepReplacedFiles => 24 * HOUR,
            // It deletes what it found more than a month before.
            Self::SweepTables => 24 * HOUR,
        }
    }

    /// Where its work waits, if it has any that somebody else could count.
    pub fn waiting_list(self) -> Option<&'static str> {
        match self {
            Self::ReviewGroups => Some(REVIEW_REQUESTS),
            Self::Investigate => Some(WAITING_CASES),
            Self::RepairParsers => Some(UNREAD_LOGS),
            Self::CheckSilence
            | Self::CheckVolumes
            | Self::CheckLateness
            | Self::FindSlowAttacks
            | Self::ApplySettings
            | Self::TidyTables(_)
            | Self::ListOutdatedCopies
            | Self::SweepRawFiles
            | Self::SweepInbox
            | Self::SweepReplacedFiles
            | Self::SweepTables
            | Self::SendOwnLogs => None,
        }
    }

    /// Also when as much was spent as a person allowed. Without new events, the checks would find that everybody is silent.
    pub fn goes_on_at_the_limit(self) -> bool {
        matches!(
            self,
            Self::SweepRawFiles
                | Self::SweepInbox
                | Self::SweepReplacedFiles
                | Self::SweepTables
                | Self::SendOwnLogs
        )
    }

    /// The same after a run that failed, or that did not happen.
    pub fn retry_interval(self) -> Duration {
        self.interval().min(10 * MINUTE)
    }
}

impl FromStr for Job {
    type Err = String;

    fn from_str(name: &str) -> std::result::Result<Self, String> {
        let job = Self::all().into_iter().find(|job| job.name() == name);
        job.ok_or_else(|| format!("there is no job {name}"))
    }
}

impl TryFrom<String> for Job {
    type Error = String;

    fn try_from(name: String) -> std::result::Result<Self, String> {
        name.parse()
    }
}

/// Whoever does the jobs.
pub struct Jobs {
    pub silence_checker: SilenceChecker,
    pub volume_checker: VolumeChecker,
    pub lateness_checker: LatenessChecker,
    pub slow_attack_finder: SlowAttackFinder,
    pub group_reviewer: GroupReviewer,
    pub investigator: Investigator,
    pub parser_repairer: ParserRepairer,
    pub raw_sweeper: RawSweeper,
    pub inbox_sweeper: InboxSweeper,
    pub replaced_file_sweeper: ReplacedFileSweeper,
    pub leftover_sweeper: LeftoverSweeper,
    pub own_log_sender: OwnLogSender,
    pub tidy_planners: PerPart<TidyPlanner>,
    pub query_engine: Arc<DuckDbEngine>,
}

impl Jobs {
    pub fn new(seams: &Seams, tables: Arc<IcebergTables>, query_engine: Arc<DuckDbEngine>) -> Self {
        Self {
            silence_checker: seams.silence_checker(),
            volume_checker: seams.volume_checker(),
            lateness_checker: seams.lateness_checker(),
            slow_attack_finder: seams.slow_attack_finder(),
            group_reviewer: seams.group_reviewer(),
            investigator: seams.investigator(),
            parser_repairer: seams.parser_repairer(),
            raw_sweeper: seams.raw_sweeper(),
            inbox_sweeper: seams.inbox_sweeper(),
            replaced_file_sweeper: seams.replaced_file_sweeper(),
            leftover_sweeper: seams.leftover_sweeper(tables.clone()),
            own_log_sender: seams.own_log_sender(),
            tidy_planners: PerPart::new(|part| seams.tidy_planner(tables.clone(), part)),
            query_engine,
        }
    }

    /// Does the job once, and returns how long to wait before the next time.
    pub async fn run(&self, job: Job) -> Duration {
        match self.run_once(job).await {
            true => job.interval(),
            false => job.retry_interval(),
        }
    }

    /// Whether all of it worked. The log says what did not.
    pub async fn run_once(&self, job: Job) -> bool {
        match job {
            Job::CheckSilence => done(job, self.silence_checker.check().await).is_some(),
            Job::CheckVolumes => done(job, self.volume_checker.check().await).is_some(),
            Job::CheckLateness => done(job, self.lateness_checker.check().await)
                .is_some_and(|report| report.failed == 0),
            Job::FindSlowAttacks => done(job, self.slow_attack_finder.look().await)
                .is_some_and(|report| report.failed == 0),
            Job::ReviewGroups => done(job, self.group_reviewer.review_waiting().await).is_some(),
            Job::Investigate => done(job, self.investigator.investigate_waiting().await).is_some(),
            // Logs that failed under the old settings are read again after it.
            Job::ApplySettings => {
                done(job, self.parser_repairer.promoter.apply_settings().await).is_some()
            }
            Job::RepairParsers => done(job, self.parser_repairer.repair_waiting().await).is_some(),
            Job::TidyTables(part) => done(job, self.tidy_planners.of(part).plan().await).is_some(),
            Job::ListOutdatedCopies => {
                done(job, self.query_engine.list_outdated_copies().await).is_some()
            }
            Job::SweepRawFiles => done(job, self.raw_sweeper.sweep().await).is_some(),
            Job::SweepInbox => done(job, self.inbox_sweeper.sweep().await).is_some(),
            Job::SweepReplacedFiles => {
                done(job, self.replaced_file_sweeper.sweep().await).is_some()
            }
            Job::SweepTables => done(job, self.leftover_sweeper.sweep().await).is_some(),
            Job::SendOwnLogs => done(job, self.own_log_sender.send_waiting().await).is_some(),
        }
    }
}

fn done<R: Debug>(job: Job, result: Result<R>) -> Option<R> {
    match &result {
        Ok(report) => tracing::debug!(?job, ?report, "a job is done"),
        Err(error) => tracing::error!(?job, %error, "a job failed"),
    }
    result.ok()
}
