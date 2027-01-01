use std::collections::BTreeMap;
use std::error::Error;
use std::sync::Arc;
use std::time::Duration;

use budget::SpendingLimit;
use serde::Deserialize;
use siem_contracts::InterfaceError;
use siem_contracts::decisions::{CopiesChoice, CopiesFacts, DecisionProgram};
use siem_contracts::interfaces::{Budget, Clock, Copies, Fleet, Kv, Work};
use siem_contracts::waiting_list::WorkInList;

use crate::part_opener::PartOpener;
use crate::running_costs::RunningCosts;
use crate::{Job, Queues, Stage};

/// From one look to the next.
pub const LOOK_INTERVAL: Duration = Duration::from_secs(15);
const SHRINK_AFTER: Duration = Duration::from_secs(60);
/// The jobs that follow the work of a service, such as the merge of small files, need some time after it.
const REST_AFTER: Duration = Duration::from_secs(10 * 60);

/// A program whose number of copies follows its work.
#[derive(Clone, Debug, Deserialize)]
pub struct ScaledProgram {
    pub stages: Vec<Stage>,
    pub jobs: Vec<Job>,
    /// It never gets more copies.
    pub most: u64,
    /// The budget for which its copies count.
    pub budget: siem_contracts::Stage,
    /// Of one copy.
    pub microusd_per_hour: u64,
}

impl ScaledProgram {
    fn goes_on_at_the_limit(&self) -> bool {
        self.stages.iter().any(|stage| stage.goes_on_at_the_limit())
            || self.jobs.iter().any(|job| job.goes_on_at_the_limit())
    }
}

/// Everything through which the scaler reaches other processes.
pub struct ScalerSeams {
    pub kv: Arc<dyn Kv>,
    pub clock: Arc<dyn Clock>,
    pub fleet: Arc<dyn Fleet>,
    pub decision: Arc<dyn DecisionProgram<CopiesChoice>>,
    pub limit: SpendingLimit,
    /// Hears what the copies cost.
    pub budget: Arc<dyn Budget>,
}

/// Gives each program as many copies as its work needs, and none without work. The proved program V44 decides how many.
/// At the spending limit, only those go on that store logs or tell people something.
pub struct Scaler {
    seams: ScalerSeams,
    programs: Vec<WatchedProgram>,
    part_opener: PartOpener,
    is_limit_reached: bool,
}

struct WatchedProgram {
    name: String,
    most: u64,
    goes_on_at_the_limit: bool,
    costs: RunningCosts,
    work: Vec<WatchedWork>,
    /// What the last look wanted or found, and since when.
    wanted: Option<u64>,
    wanted_since_ms: i64,
}

struct WatchedWork {
    work: Arc<dyn Work>,
    last_waited_ms: i64,
}

impl Scaler {
    pub fn new(
        programs: BTreeMap<String, ScaledProgram>,
        queues: &Queues<Arc<dyn Work>>,
        seams: ScalerSeams,
    ) -> Self {
        let watched = |(name, program): (String, ScaledProgram)| {
            let in_queues = program
                .stages
                .iter()
                .map(|stage| stage.input(queues).clone());
            let lists = program.jobs.iter().filter_map(|job| job.waiting_list());
            let in_lists = lists.map(|partition| -> Arc<dyn Work> {
                Arc::new(WorkInList {
                    kv: seams.kv.clone(),
                    clock: seams.clock.clone(),
                    partition,
                })
            });
            WatchedProgram {
                name,
                most: program.most,
                goes_on_at_the_limit: program.goes_on_at_the_limit(),
                costs: RunningCosts::new(program.budget, program.microusd_per_hour),
                work: in_queues.chain(in_lists).map(WatchedWork::new).collect(),
                wanted: None,
                wanted_since_ms: 0,
            }
        };
        Self {
            programs: programs.into_iter().map(watched).collect(),
            part_opener: PartOpener::new(seams.kv.clone(), queues.parsed.clone()),
            seams,
            is_limit_reached: false,
        }
    }

    /// At the spending limit nobody commits, so more parts would not help.
    async fn open_or_close_parts(&mut self) -> Result<(), Box<dyn Error + Send + Sync>> {
        if self.is_limit_reached {
            return Ok(());
        }
        let now_ms = self.seams.clock.now().unix_ms()?;
        Ok(self.part_opener.look(now_ms).await?)
    }

    /// Trouble with one program does not stop the others. Its number of copies stays as it is until the next look.
    pub async fn look(&mut self) {
        match self.seams.limit.status().await {
            Ok(limit) => self.is_limit_reached = limit.is_reached,
            Err(error) => tracing::error!(%error, "the spending limit was not checked"),
        }
        if let Err(error) = self.open_or_close_parts().await {
            tracing::error!(%error, "the number of open parts was not checked");
        }
        for program in &mut self.programs {
            let looked = program.look(&self.seams, self.is_limit_reached).await;
            if let Err(error) = looked {
                tracing::error!(program = program.name, %error, "the number of copies was not checked");
            }
        }
    }
}

impl WatchedProgram {
    async fn look(
        &mut self,
        seams: &ScalerSeams,
        is_limit_reached: bool,
    ) -> Result<(), Box<dyn Error + Send + Sync>> {
        let now_ms = seams.clock.now().unix_ms()?;
        let copies = seams.fleet.copies(&self.name).await?;
        let noted = self
            .costs
            .note(copies.running, now_ms, &*seams.budget)
            .await;
        if let Err(error) = noted {
            tracing::error!(program = self.name, %error, "a cost was not recorded and is tried again");
        }
        self.note(copies.wanted, now_ms);
        let must_pause = is_limit_reached && !self.goes_on_at_the_limit;
        let most = if must_pause { 0 } else { self.most };
        let mut enough = 0;
        for work in &mut self.work {
            let facts = work
                .look(copies, most, self.wanted_since_ms, now_ms)
                .await?;
            let answer = seams.decision.ask(&facts).await?;
            enough = enough.max(answer.copies);
        }
        if enough != copies.wanted {
            tracing::info!(
                program = self.name,
                ?copies,
                enough,
                "another number of copies"
            );
            seams.fleet.want(&self.name, enough).await?;
            self.note(enough, now_ms);
        }
        Ok(())
    }

    fn note(&mut self, wanted: u64, now_ms: i64) {
        if self.wanted != Some(wanted) {
            self.wanted = Some(wanted);
            self.wanted_since_ms = now_ms;
        }
    }
}

impl WatchedWork {
    fn new(work: Arc<dyn Work>) -> Self {
        Self {
            work,
            last_waited_ms: 0,
        }
    }

    async fn look(
        &mut self,
        copies: Copies,
        most: u64,
        wanted_since_ms: i64,
        now_ms: i64,
    ) -> Result<CopiesFacts, InterfaceError> {
        let amount = self.work.amount().await?;
        if amount.waiting > 0 {
            self.last_waited_ms = now_ms;
        }
        let calm_since_ms = self.last_waited_ms.max(wanted_since_ms);
        Ok(CopiesFacts {
            waiting: amount.waiting,
            in_work: amount.in_work,
            wanted: copies.wanted,
            running: copies.running,
            most,
            // A clock that goes back must not look like a long calm.
            calm: u64::try_from(now_ms - calm_since_ms).unwrap_or(0),
            shrink_after: in_ms(SHRINK_AFTER),
            rest_after: in_ms(REST_AFTER),
        })
    }
}

fn in_ms(time: Duration) -> u64 {
    u64::try_from(time.as_millis()).expect("it is a short time")
}
