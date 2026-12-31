use async_trait::async_trait;
use score::{ScoreReader, case_status};
use siem_contracts::decisions::{
    Investigating, InvestigatingCall, InvestigatingReply, InvestigationOutcome, ModelWish, Services,
};
use siem_contracts::indexed_values::{index_types, wanted_values};
use siem_contracts::interfaces::Queue;
use siem_contracts::{
    Alert, AlertKind, CaseChange, CaseHistory, CaseRequest, ErrorKind, Id, InterfaceError,
    Microusd, ModelOutcome, ModelTask, Priority, QueryEvidence, QueryRequest, Report,
    SchemaVersion, Severity, SpendContext,
};
use uuid::Uuid;

use crate::Investigator;
use crate::case_spending::{CaseSpending, SeenSpending};
use crate::next_step::{NextStep, Period, WantedQuery, WrittenReport, read_next_step};
use crate::question::{Correction, Event, Progress, context, first_query, question};
use crate::reports::{ReportFolder, report, summary};
use crate::results::{self, Ended};
use crate::waiting_cases::{WaitingCase, waiting_cases};

/// Carries out what the program asks for while it investigates `cases`.
pub(crate) struct InvestigationServices<'a> {
    investigator: &'a Investigator,
    cases: &'a [WaitingCase],
    current: Option<Current>,
}

/// What is known about the case that was loaded last.
struct Current {
    /// As it was written last.
    case: WaitingCase,
    /// Names this investigation.
    run: Id,
    folder: ReportFolder,
    /// As it was read or written last.
    spending: Option<SeenSpending>,
    /// What this investigation has cost.
    cost: Microusd,
    events: Vec<Event>,
    /// Of each saved result.
    evidence: Vec<QueryEvidence>,
    next_query: Option<WantedQuery>,
    /// In the last answer of a model.
    written: Option<WrittenReport>,
    correction: Option<Correction>,
    lacks_stronger_model: bool,
    saved: Option<Report>,
}

#[derive(Debug, thiserror::Error)]
enum ServiceError {
    #[error(transparent)]
    Interface(#[from] InterfaceError),
    #[error("the program asked about something that it did not load")]
    Unknown,
    #[error("the program accepted a report that names an unknown result")]
    Unsupported,
}

type Result<T> = std::result::Result<T, ServiceError>;

#[async_trait]
impl Services<Investigating> for InvestigationServices<'_> {
    async fn answer(&mut self, call: InvestigatingCall) -> InvestigatingReply {
        self.carry_out(call).await.unwrap_or_else(|error| {
            tracing::warn!(%error, "a step of an investigation failed");
            InvestigatingReply::NotDone
        })
    }
}

impl<'a> InvestigationServices<'a> {
    pub fn new(investigator: &'a Investigator, cases: &'a [WaitingCase]) -> Self {
        Self {
            investigator,
            cases,
            current: None,
        }
    }

    async fn carry_out(&mut self, call: InvestigatingCall) -> Result<InvestigatingReply> {
        match call {
            InvestigatingCall::Load { message } => return self.load(message),
            InvestigatingCall::Look => return self.look().await,
            InvestigatingCall::Ask {
                wants_stronger_model,
                is_last,
                max_cost_microusd,
            } => {
                let max_cost = Microusd(max_cost_microusd);
                return self.ask(wants_stronger_model, is_last, max_cost).await;
            }
            InvestigatingCall::Query { max_cost_microusd } => {
                return self.query(Microusd(max_cost_microusd)).await;
            }
            InvestigatingCall::Claim { until_unix_ms } => self.claim(until_unix_ms).await?,
            InvestigatingCall::Reserve { total_microusd } => self.reserve(total_microusd).await?,
            InvestigatingCall::Save { outcome } => self.save(outcome).await?,
            InvestigatingCall::File => self.file().await?,
            InvestigatingCall::Tell => self.tell().await?,
            InvestigatingCall::Close => {
                let list = waiting_cases(&*self.investigator.kv);
                list.close(&self.current()?.case).await?;
            }
        }
        Ok(InvestigatingReply::Done)
    }

    fn load(&mut self, index: u32) -> Result<InvestigatingReply> {
        let case = self.cases.get(index as usize);
        let case = case.ok_or(ServiceError::Unknown)?.clone();
        let run = Id::try_from(Uuid::new_v4().to_string()).expect("hex digits and hyphens");
        let not_before = case.not_before_unix_ms;
        self.current = Some(Current {
            folder: ReportFolder::new(case.about.case_id.clone(), run.clone()),
            next_query: Some(first_query(&case.about)),
            case,
            run,
            spending: None,
            cost: Microusd(0),
            events: Vec::new(),
            evidence: Vec::new(),
            written: None,
            correction: None,
            lacks_stronger_model: false,
            saved: None,
        });
        Ok(InvestigatingReply::Request {
            now_unix_ms: since_1970(self.investigator.clock.now().unix_ms().unwrap_or(0)),
            not_before_unix_ms: since_1970(not_before),
            limit_microusd: *self.investigator.case_limit,
        })
    }

    async fn claim(&mut self, until_unix_ms: u64) -> Result<()> {
        let until = i64::try_from(until_unix_ms).map_err(|_| ServiceError::Unknown)?;
        let list = waiting_cases(&*self.investigator.kv);
        let claimed = list.claim(&self.current()?.case, until).await?;
        self.current_mut()?.case = claimed;
        Ok(())
    }

    async fn look(&mut self) -> Result<InvestigatingReply> {
        let kv = &*self.investigator.kv;
        let case_id = &self.case()?.case_id;
        let root = ScoreReader(kv).root(case_id).await?;
        let status = case_status(kv, case_id).await?;
        let is_settled = root != *case_id || status.is_some_and(|status| status.is_closed);
        let spending = CaseSpending(kv).look(case_id).await?;
        let reserved_microusd = spending.reserved_microusd;
        self.current_mut()?.spending = Some(spending);
        Ok(InvestigatingReply::Case {
            is_settled,
            reserved_microusd,
        })
    }

    async fn reserve(&mut self, total_microusd: u64) -> Result<()> {
        let spending = self.current()?.spending.as_ref();
        let spending = spending.ok_or(ServiceError::Unknown)?;
        let written = CaseSpending(&*self.investigator.kv)
            .write(&self.case()?.case_id, spending, total_microusd)
            .await?;
        self.current_mut()?.spending = Some(written);
        Ok(())
    }

    /// An error means that a provider may have been paid. If the gateway refuses the question, it was not.
    async fn ask(
        &mut self,
        wants_stronger_model: bool,
        is_last: bool,
        max_cost: Microusd,
    ) -> Result<InvestigatingReply> {
        let current = self.current()?;
        let progress = Progress {
            case: &current.case.about,
            now: &self.investigator.clock.now(),
            events: &current.events,
            correction: current.correction,
            is_last,
            can_go_deeper: !wants_stronger_model && !current.lacks_stronger_model,
        };
        let purpose = match wants_stronger_model {
            true => ModelTask::InvestigateComplex,
            false => ModelTask::InvestigateSimple,
        };
        let question = question(&progress, purpose, max_cost);
        let outcome = match self.investigator.models.complete(&question).await {
            Err(error) if error.kind == ErrorKind::Permanent => {
                tracing::error!(%error, "alarm: a question of an investigation was refused");
                None
            }
            outcome => Some(outcome?),
        };
        let current = self.current_mut()?;
        current.written = None;
        let (cost, step) = match outcome {
            None | Some(ModelOutcome::NoUsableModel { .. }) => {
                current.lacks_stronger_model |= wants_stronger_model;
                return Ok(answer(Microusd(0), ModelWish::NotAsked));
            }
            Some(ModelOutcome::Failed {
                cost_microusd,
                reason,
            }) => {
                tracing::warn!(
                    reason = reason.as_str(),
                    "a model gave no answer in an investigation"
                );
                (cost_microusd, None)
            }
            Some(ModelOutcome::Completed {
                output,
                cost_microusd,
                ..
            }) => (cost_microusd, read_next_step(output)),
        };
        current.cost = Microusd(current.cost.saturating_add(*cost));
        Ok(answer(cost, current.follow(step)))
    }

    async fn query(&mut self, max_cost: Microusd) -> Result<InvestigatingReply> {
        let current = self.current()?;
        let wanted = current.next_query.clone().ok_or(ServiceError::Unknown)?;
        let context = context(&current.case.about.trace_id);
        let ended = match self.request(&wanted, context, max_cost).await? {
            Err(reason) => Ended::refused(reason),
            Ok(request) => {
                results::run(
                    &*self.investigator.queries,
                    &request,
                    &wanted.purpose,
                    self.investigator.query_time_limit,
                )
                .await
            }
        };
        let current = self.current()?;
        let number = current.evidence.len();
        let saved = match ended.result {
            Err(reason) => Err(reason),
            Ok(result) => {
                let blobs = &*self.investigator.blobs;
                match current.folder.save_result(blobs, number, &result).await {
                    Ok(result_path) => Ok((result, result_path)),
                    Err(error) => {
                        tracing::warn!(%error, "a result was not saved");
                        Err("the result could not be saved".to_owned())
                    }
                }
            }
        };
        let current = self.current_mut()?;
        current.next_query = None;
        current.cost = Microusd(current.cost.saturating_add(*ended.cost));
        let is_saved = saved.is_ok();
        current.events.push(match saved {
            Ok((result, result_path)) => {
                current.evidence.push(QueryEvidence {
                    query: wanted.sql,
                    result_path,
                    having: result.having.clone(),
                    window: result.window.clone(),
                });
                Event::Found { number, result }
            }
            Err(reason) => Event::NotFound {
                sql: wanted.sql,
                reason,
            },
        });
        Ok(InvestigatingReply::Result {
            cost_microusd: *ended.cost,
            is_saved,
        })
    }

    /// Fails with what the model has to know if it asks for something that nobody can look for.
    async fn request(
        &self,
        wanted: &WantedQuery,
        context: SpendContext,
        max_cost_microusd: Microusd,
    ) -> Result<std::result::Result<QueryRequest, String>> {
        let Ok(window) = wanted.period.as_ref().map(Period::window).transpose() else {
            return Ok(Err(
                "the period needs two times such as 2026-01-15T10:00:00Z".to_owned(),
            ));
        };
        let having = match &wanted.value {
            None => Vec::new(),
            Some(value) => {
                let types = index_types(&*self.investigator.kv).await?;
                wanted_values(&types, None, value)
            }
        };
        if wanted.value.is_some() && having.is_empty() {
            return Ok(Err("nothing in the index can have this value".to_owned()));
        }
        Ok(Ok(QueryRequest {
            context,
            sql: wanted.sql.clone(),
            having,
            window,
            max_cost_microusd,
        }))
    }

    async fn save(&mut self, outcome: InvestigationOutcome) -> Result<()> {
        let current = self.current()?;
        let report = report(
            &current.case.about,
            outcome,
            current.written.as_ref(),
            &current.evidence,
            current.cost,
        );
        let report = report.ok_or(ServiceError::Unsupported)?;
        let Investigator {
            kv, blobs, clock, ..
        } = self.investigator;
        current
            .folder
            .save_report(&**blobs, &**kv, &report, clock.now())
            .await?;
        self.current_mut()?.saved = Some(report);
        Ok(())
    }

    async fn file(&self) -> Result<()> {
        let case = self.case()?;
        let change = CaseHistory {
            schema_version: version_1(),
            trace_id: case.trace_id.clone(),
            case_id: case.case_id.clone(),
            changed_at: self.investigator.clock.now(),
            change: CaseChange::ReportReceived,
            signal_ids: Vec::new(),
            actor: "investigation".parse().expect("it is not empty"),
            merged_into_case_id: None,
            verdict_label: None,
            note: None,
        };
        send(&*self.investigator.case_history, &change).await
    }

    async fn tell(&self) -> Result<()> {
        let current = self.current()?;
        let report = current.saved.as_ref().ok_or(ServiceError::Unknown)?;
        let case = &current.case.about;
        let (title, body) = summary(report);
        let alert = Alert {
            schema_version: version_1(),
            trace_id: case.trace_id.clone(),
            alert_id: current.run.clone(),
            kind: AlertKind::ReportReady,
            severity: match case.priority {
                Priority::High => Severity::High,
                Priority::Normal | Priority::Low => Severity::Medium,
            },
            title,
            body,
            link: None,
            created_at: self.investigator.clock.now(),
        };
        send(&*self.investigator.alerts, &alert).await
    }

    fn case(&self) -> Result<&CaseRequest> {
        Ok(&self.current()?.case.about)
    }

    fn current(&self) -> Result<&Current> {
        self.current.as_ref().ok_or(ServiceError::Unknown)
    }

    fn current_mut(&mut self) -> Result<&mut Current> {
        self.current.as_mut().ok_or(ServiceError::Unknown)
    }
}

impl Current {
    /// Notes what the answer of a model means for the next step.
    fn follow(&mut self, step: Option<NextStep>) -> ModelWish {
        self.correction = None;
        match step {
            Some(NextStep::Query(query)) if query.period.is_some() => {
                self.next_query = Some(query);
                ModelWish::Query
            }
            Some(NextStep::GoDeeper { reason }) => {
                self.events.push(Event::WentDeeper { reason });
                ModelWish::StrongerModel
            }
            Some(NextStep::Report(written)) => {
                let draft = written.draft();
                self.written = Some(written);
                // If the program accepts the report, nobody is asked again.
                self.correction = Some(Correction::NoSupport);
                ModelWish::Report(draft)
            }
            Some(NextStep::Query(_)) | None => {
                self.correction = Some(Correction::Unreadable);
                ModelWish::Nothing
            }
        }
    }
}

fn answer(cost: Microusd, wish: ModelWish) -> InvestigatingReply {
    InvestigatingReply::Answer {
        cost_microusd: *cost,
        wish,
    }
}

async fn send(queue: &dyn Queue, record: &impl serde::Serialize) -> Result<()> {
    let message = serde_json::to_string(record).expect("contract records are valid JSON");
    Ok(queue.send(&message).await?)
}

fn version_1() -> SchemaVersion {
    SchemaVersion::try_from(1).expect("version 1 exists")
}

fn since_1970(unix_ms: i64) -> u64 {
    u64::try_from(unix_ms).unwrap_or(0)
}
