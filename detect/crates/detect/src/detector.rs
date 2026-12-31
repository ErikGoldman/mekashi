use std::sync::Arc;

use async_trait::async_trait;
use siem_contracts::batch::run_stage;
use siem_contracts::decisions::{DecisionProgram, Detecting, LookCheck, StageProgram};
use siem_contracts::interfaces::{Clock, Disposition, Handler, Message, Queue, RunningCounts};

use crate::detect_services::DetectServices;
use crate::{RuleBook, StoredEvents};

/// Applies the rules to each raw object whose events are in the table.
///
/// The proved program `core/detector` runs the stage. It decides what is a signal, alerts people before it
/// does anything else, and finishes a message only when everybody knows of its signals.
/// [`DetectServices`] carries the steps out.
///
/// Several detectors can work at the same time. If a rule counts events, they add up what they find, and read the events
/// of a group only if it can have a match that nobody knows yet.
pub struct Detector {
    pub events: Arc<dyn StoredEvents>,
    pub rules: RuleBook,
    /// How many events each group has.
    pub counts: Arc<dyn RunningCounts>,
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
    pub clock: Arc<dyn Clock>,
    pub program: Arc<dyn StageProgram<Detecting>>,
    pub look_check: Arc<dyn DecisionProgram<LookCheck>>,
}

#[async_trait]
impl Handler for Detector {
    async fn handle(&self, messages: &[Message]) -> Disposition {
        let mut services = DetectServices::new(self, messages);
        run_stage(&*self.program, &mut services, messages).await
    }
}
