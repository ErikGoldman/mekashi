use std::fmt::Debug;
use std::sync::Arc;
use std::time::Duration;

use detect::{LatenessChecker, SilenceChecker, SlowAttackFinder, VolumeChecker};
use ingest::{InboxSweeper, RawSweeper};
use investigate::Investigator;
use parsers::ParserRepairer;
use score::GroupReviewer;
use siem_contracts::Result;
use storage::{DuckDbEngine, IcebergTables};

use crate::Seams;

const SECOND: Duration = Duration::from_secs(1);
const MINUTE: Duration = Duration::from_secs(60);
const HOUR: Duration = Duration::from_secs(60 * 60);

/// Work that no message starts. Two processes may do the same job at once, but they may pay twice for a model.
#[derive(Clone, Copy, Debug, PartialEq, Eq, clap::ValueEnum)]
pub enum Job {
    CheckSilence,
    CheckVolumes,
    CheckLateness,
    FindSlowAttacks,
    ReviewGroups,
    Investigate,
    RepairParsers,
    TidyTables,
    ListOutdatedCopies,
    SweepRawFiles,
    SweepInbox,
}

impl Job {
    pub const ALL: [Self; 11] = [
        Self::CheckSilence,
        Self::CheckVolumes,
        Self::CheckLateness,
        Self::FindSlowAttacks,
        Self::ReviewGroups,
        Self::Investigate,
        Self::RepairParsers,
        Self::TidyTables,
        Self::ListOutdatedCopies,
        Self::SweepRawFiles,
        Self::SweepInbox,
    ];

    /// From the end of one run to the start of the next.
    pub fn interval(self) -> Duration {
        match self {
            Self::ReviewGroups | Self::Investigate | Self::RepairParsers => 5 * SECOND,
            // A query reads a file without the index until then.
            Self::TidyTables => 10 * SECOND,
            Self::CheckSilence => 30 * SECOND,
            Self::CheckVolumes => 10 * MINUTE,
            Self::CheckLateness
            | Self::ListOutdatedCopies
            | Self::SweepRawFiles
            | Self::SweepInbox => HOUR,
            // Its query reads a month of signals.
            Self::FindSlowAttacks => 24 * HOUR,
        }
    }

    /// The same after a run that failed, or that did not happen.
    pub fn retry_interval(self) -> Duration {
        self.interval().min(10 * MINUTE)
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
    pub tables: Arc<IcebergTables>,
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
            tables,
            query_engine,
        }
    }

    /// Does the job once, and returns how long to wait before the next time.
    pub async fn run(&self, job: Job) -> Duration {
        let is_done = match job {
            Job::CheckSilence => done(job, self.silence_checker.check().await).is_some(),
            Job::CheckVolumes => done(job, self.volume_checker.check().await).is_some(),
            Job::CheckLateness => done(job, self.lateness_checker.check().await)
                .is_some_and(|report| report.failed == 0),
            Job::FindSlowAttacks => done(job, self.slow_attack_finder.look().await)
                .is_some_and(|report| report.failed == 0),
            Job::ReviewGroups => done(job, self.group_reviewer.review_waiting().await).is_some(),
            Job::Investigate => done(job, self.investigator.investigate_waiting().await).is_some(),
            Job::RepairParsers => {
                // First, so that logs that failed under the old settings are read again soon.
                let applied =
                    done(job, self.parser_repairer.promoter.apply_settings().await).is_some();
                done(job, self.parser_repairer.repair_waiting().await).is_some() && applied
            }
            Job::TidyTables => {
                // Merges first, so that the index has the new files soon.
                let merged = done(job, self.tables.merge_small_files().await).is_some();
                done(job, self.tables.update_value_index().await).is_some() && merged
            }
            Job::ListOutdatedCopies => {
                done(job, self.query_engine.list_outdated_copies().await).is_some()
            }
            Job::SweepRawFiles => done(job, self.raw_sweeper.sweep().await).is_some(),
            Job::SweepInbox => done(job, self.inbox_sweeper.sweep().await).is_some(),
        };
        match is_done {
            true => job.interval(),
            false => job.retry_interval(),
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
