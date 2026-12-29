use std::cmp::Reverse;
use std::sync::Arc;
use std::time::Duration;

use siem_contracts::batch::run_stage;
use siem_contracts::decisions::{Investigating, StageProgram};
use siem_contracts::interfaces::{BlobStore, Clock, Kv, Message, ModelGateway, QueryEngine, Queue};
use siem_contracts::{Microusd, Result};

use crate::investigation_services::InvestigationServices;
use crate::question::first_question;
use crate::waiting_cases::{WaitingCase, waiting_cases};

/// The usual most that one case may cost, in all its investigations.
pub const CASE_LIMIT: Microusd = Microusd(5_000_000);

/// Lets a model investigate the cases that wait. It runs queries, and writes a report for people. It can propose what
/// to do, and never does it.
///
/// The proved program `core/investigator` runs it, with the rule V12. [`InvestigationServices`] carries the steps out.
/// A case that changes is investigated again, but at most once an hour.
pub struct Investigator {
    pub kv: Arc<dyn Kv>,
    /// Receives the reports, and the results that they name.
    pub blobs: Arc<dyn BlobStore>,
    pub models: Arc<dyn ModelGateway>,
    pub queries: Arc<dyn QueryEngine>,
    /// Receives a [`CaseHistory`](siem_contracts::CaseHistory) for each report. Read by Storage.
    pub case_history: Arc<dyn Queue>,
    /// Receives an [`Alert`](siem_contracts::Alert) for each report. Read by Console.
    pub alerts: Arc<dyn Queue>,
    pub clock: Arc<dyn Clock>,
    pub program: Arc<dyn StageProgram<Investigating>>,
    pub case_limit: Microusd,
    /// A query that takes longer is cancelled.
    pub query_time_limit: Duration,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct InvestigationReport {
    pub finished: usize,
    /// They were investigated a short time ago, no model is there, or something failed.
    pub still_waiting: usize,
}

impl Investigator {
    /// Investigates every case that waits and is due, one after the other. Call it every few seconds.
    pub async fn investigate_waiting(&self) -> Result<InvestigationReport> {
        let mut report = InvestigationReport::default();
        let mut page = None;
        loop {
            let found = waiting_cases(&*self.kv).waiting(page.as_deref()).await?;
            let now = self.clock.now().unix_ms().unwrap_or(0);
            let (mut due, others): (Vec<WaitingCase>, Vec<_>) = found
                .waiting
                .into_iter()
                .partition(|case| case.not_before_unix_ms <= now);
            due.sort_by_key(|case| Reverse(case.about.score));
            report.still_waiting += others.len();
            self.investigate(&due, &mut report).await?;
            page = found.next_page;
            if page.is_none() {
                return Ok(report);
            }
        }
    }

    async fn investigate(
        &self,
        cases: &[WaitingCase],
        report: &mut InvestigationReport,
    ) -> Result<()> {
        let Some(first) = cases.first() else {
            return Ok(());
        };
        // Otherwise each case would wait another hour, also if a person assigns a model now.
        if !self.models.can_ask(&first_question(&first.about)).await? {
            report.still_waiting += cases.len();
            return Ok(());
        }
        let messages: Vec<Message> = cases.iter().map(as_message).collect();
        let mut services = InvestigationServices::new(self, cases);
        let disposition = run_stage(&*self.program, &mut services, &messages).await;
        report.finished += disposition.succeeded.len();
        report.still_waiting += disposition.retry.len();
        Ok(())
    }
}

/// No queue holds it. Whatever is not finished still waits in the KV store.
fn as_message(case: &WaitingCase) -> Message {
    Message {
        message_id: case.key.sort.clone(),
        body: String::new(),
        attempt: 1,
    }
}
