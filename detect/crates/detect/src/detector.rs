use std::sync::Arc;

use async_trait::async_trait;
use siem_contracts::BlobPath;
use siem_contracts::batch::run_stage;
use siem_contracts::decisions::{DecisionProgram, Detecting, LookCheck, StageProgram};
use siem_contracts::detected_files::DetectedFiles;
use siem_contracts::interfaces::{
    BlobStore, Clock, Disposition, Handler, Kv, Message, Queue, RunningCounts,
};
use siem_contracts::progress::Progress;

use crate::detect_services::DetectServices;
use crate::look::read_committed;
use crate::{KnownGroups, NotedGaps, RuleBook, WatchedArrivals};

/// Applies the rules to each raw object whose events are in the table.
///
/// The proved program `core/detector` runs the stage. It decides what is a signal, alerts people before it
/// does anything else, and finishes a message only when everybody knows of its signals.
/// [`DetectServices`] carries the steps out.
///
/// Several detectors can work at the same time. If a rule counts events, each detector writes down what it finds of a group
/// and adds it to the counts of the others. It reads the notes of all only if the group can have a match that nobody knows
/// yet. So it never searches the table, and the work grows with the new events alone.
pub struct Detector {
    /// Where the files of the tables are.
    pub table_files: Arc<dyn BlobStore>,
    /// Says that nobody needs a file of these for detection any more.
    pub detected: DetectedFiles,
    pub rules: RuleBook,
    /// How many events each group has.
    pub counts: Arc<dyn RunningCounts>,
    pub known_groups: KnownGroups,
    /// The events themselves, by group.
    pub notes: Arc<dyn Kv>,
    /// Receives an [`Alert`](siem_contracts::Alert) for each mandatory alert. Read by the Console.
    pub alerts: Arc<dyn Queue>,
    /// Receives each [`Signal`](siem_contracts::Signal). Read by Scoring.
    pub signals: Arc<dyn Queue>,
    /// Receives each [`Signal`](siem_contracts::Signal) too. Read by Storage.
    pub signal_rows: Arc<dyn Queue>,
    /// Receives a [`SignalEntity`](siem_contracts::SignalEntity) for each entity. Read by Storage.
    pub entity_rows: Arc<dyn Queue>,
    /// Receives a [`StageStat`](siem_contracts::StageStat) for every raw object. Read by Storage.
    pub stats: Arc<dyn Queue>,
    /// Read by the [`SilenceChecker`](crate::SilenceChecker).
    pub arrivals: WatchedArrivals,
    /// Read by it too.
    pub progress: Progress,
    /// Read by the [`LatenessChecker`](crate::LatenessChecker).
    pub gaps: NotedGaps,
    pub clock: Arc<dyn Clock>,
    pub program: Arc<dyn StageProgram<Detecting>>,
    pub look_check: Arc<dyn DecisionProgram<LookCheck>>,
}

#[async_trait]
impl Handler for Detector {
    async fn handle(&self, messages: &[Message]) -> Disposition {
        let mut services = DetectServices::new(self, messages);
        let disposition = run_stage(&*self.program, &mut services, messages).await;
        self.release_files(messages, &disposition).await;
        disposition
    }
}

impl Detector {
    /// If this fails or never happens, the files only stay for some weeks longer.
    async fn release_files(&self, messages: &[Message], disposition: &Disposition) {
        let is_done = |message: &&Message| disposition.succeeded.contains(&message.message_id);
        let done = messages.iter().filter(is_done).flat_map(read_committed);
        let files = done.flat_map(|it| it.event_files);
        let files: Vec<BlobPath> = files.map(|file| file.path).collect();
        if let Err(error) = self.detected.note(&files).await {
            tracing::warn!(%error, "nobody noted that some files are not needed any more");
        }
    }
}
