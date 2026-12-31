//! Repairs parsers. When a parser cannot read some logs, a model proposes another one. If it passes the checks that every
//! parser must pass, a second model reviews it. Then it goes live, or it waits for a person.

mod proposal;
mod question;
mod repair_services;
mod review;
mod unread;

use std::sync::Arc;

use siem_contracts::Result;
use siem_contracts::batch::run_stage;
use siem_contracts::decisions::{Repairing, SourceCondition, StageProgram};
use siem_contracts::interfaces::{Clock, Kv, Message, ModelGateway, Queue};

use crate::promotion::ParserPromoter;
use crate::worker::active_seq;

use question::first_question;
use repair_services::RepairServices;
use unread::{WaitingSource, unread_logs};

pub use unread::{Cause, UNREAD_LOGS, UnreadLogs, unread_logs_of};
pub(crate) use unread::{Causes, note_unread};

/// Works off what the parse worker could not read.
///
/// The proved program `core/parser_repairer` runs it. [`RepairServices`] carries the steps out. It also sees to it that
/// a parser that a person promotes gets the logs again that the older ones could not read.
pub struct ParserRepairer {
    pub kv: Arc<dyn Kv>,
    pub models: Arc<dyn ModelGateway>,
    pub promoter: Arc<ParserPromoter>,
    /// Receives an [`Alert`](siem_contracts::Alert) for each repair, and if one is not possible. Read by Console.
    pub alerts: Arc<dyn Queue>,
    pub clock: Arc<dyn Clock>,
    pub program: Arc<dyn StageProgram<Repairing>>,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RepairReport {
    pub up_to_date: usize,
    /// They were handled a short time ago, need a person or a model, or something failed.
    pub still_waiting: usize,
}

impl ParserRepairer {
    /// Handles every source that is due, one after the other. Call it every few seconds.
    pub async fn repair_waiting(&self) -> Result<RepairReport> {
        let mut report = RepairReport::default();
        let mut page = None;
        loop {
            let found = unread_logs(&*self.kv).waiting(page.as_deref()).await?;
            let mut due: Vec<WaitingSource> = Vec::new();
            for source in found.waiting {
                match self.can_help(&source).await? {
                    true => due.push(source),
                    false => report.still_waiting += 1,
                }
            }
            let messages: Vec<Message> = due.iter().map(as_message).collect();
            if !messages.is_empty() {
                let mut services = RepairServices::new(self, &due);
                let disposition = run_stage(&*self.program, &mut services, &messages).await;
                report.up_to_date += disposition.succeeded.len();
                report.still_waiting += disposition.retry.len();
            }
            page = found.next_page;
            if page.is_none() {
                return Ok(report);
            }
        }
    }

    /// The program would find out too, but only after a claim. Then the source would have to wait for the interval, also
    /// if a person promotes a parser or assigns a model now.
    async fn can_help(&self, source: &WaitingSource) -> Result<bool> {
        if source.not_before_unix_ms > self.clock.now().unix_ms().unwrap_or(0) {
            return Ok(false);
        }
        let active_seq = active_seq(&*self.kv, &source.about.source_id).await?;
        match source.about.condition(active_seq) {
            SourceCondition::Outdated => Ok(true),
            SourceCondition::Broken => self.models.can_ask(&first_question(&source.about)).await,
            SourceCondition::Hopeless => Ok(false),
        }
    }
}

/// No queue holds it. Whatever is not finished still waits in the KV store.
fn as_message(source: &WaitingSource) -> Message {
    Message {
        message_id: source.key.sort.clone(),
        body: String::new(),
        attempt: 1,
    }
}
