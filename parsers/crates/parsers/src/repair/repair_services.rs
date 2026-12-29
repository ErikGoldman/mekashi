use async_trait::async_trait;
use siem_contracts::decisions::{
    ProposalVerdict, RepairAnswer, RepairNews, Repairing, RepairingCall, RepairingReply, Services,
    SourceCondition,
};
use siem_contracts::settings::find_record;
use siem_contracts::{
    ActiveParser, Alert, AlertKind, ErrorKind, Id, InterfaceError, ModelOutcome, NonEmptyText,
    Severity, kv_keys,
};
use uuid::Uuid;

use super::ParserRepairer;
use super::proposal::{Answer, Proposal, read_answer};
use super::question::{Refusal, question};
use super::unread::{Cause, UnreadLogs, WaitingSource, unread_logs};
use crate::parse_services::version_1;
use crate::promotion::{Candidate, PromotionError, PromotionReport};

/// Carries out what the program asks for while it repairs the parsers of `sources`.
pub(crate) struct RepairServices<'a> {
    repairer: &'a ParserRepairer,
    sources: &'a [WaitingSource],
    current: Option<Current>,
}

/// What is known about the source that was loaded last.
struct Current {
    /// As it was written last.
    source: WaitingSource,
    /// As it was read last.
    active: Option<ActiveParser>,
    /// What this repair is about.
    cause: Option<Cause>,
    proposal: Option<Proposal>,
    refusal: Option<Refusal>,
    /// Why there is no repair so far.
    problem: String,
    raw_files_read_again: usize,
}

#[derive(Debug, thiserror::Error)]
enum ServiceError {
    #[error(transparent)]
    Interface(#[from] InterfaceError),
    #[error(transparent)]
    Promotion(#[from] PromotionError),
    #[error("the program asked about something that it did not load")]
    Unknown,
}

type Result<T> = std::result::Result<T, ServiceError>;

#[async_trait]
impl Services<Repairing> for RepairServices<'_> {
    async fn answer(&mut self, call: RepairingCall) -> RepairingReply {
        self.carry_out(call).await.unwrap_or_else(|error| {
            tracing::warn!(%error, "a step of a parser repair failed");
            RepairingReply::NotDone
        })
    }
}

impl<'a> RepairServices<'a> {
    pub fn new(repairer: &'a ParserRepairer, sources: &'a [WaitingSource]) -> Self {
        Self {
            repairer,
            sources,
            current: None,
        }
    }

    async fn carry_out(&mut self, call: RepairingCall) -> Result<RepairingReply> {
        match call {
            RepairingCall::Load { message } => return self.load(message),
            RepairingCall::Look => return self.look().await.map(RepairingReply::Source),
            RepairingCall::Ask => return self.ask().await.map(RepairingReply::Answer),
            RepairingCall::Try => return self.try_out().await.map(RepairingReply::Verdict),
            RepairingCall::Claim { until_unix_ms } => self.claim(until_unix_ms).await?,
            RepairingCall::Replay => self.replay().await?,
            RepairingCall::Tell { news } => self.tell(news).await?,
            RepairingCall::GiveUp => self.give_up().await?,
            RepairingCall::Close => self.close().await?,
        }
        Ok(RepairingReply::Done)
    }

    fn load(&mut self, index: u32) -> Result<RepairingReply> {
        let source = self.sources.get(index as usize);
        let source = source.ok_or(ServiceError::Unknown)?.clone();
        let not_before = source.not_before_unix_ms;
        self.current = Some(Current {
            source,
            active: None,
            cause: None,
            proposal: None,
            refusal: None,
            problem: String::new(),
            raw_files_read_again: 0,
        });
        Ok(RepairingReply::Request {
            now_unix_ms: since_1970(self.repairer.clock.now().unix_ms().unwrap_or(0)),
            not_before_unix_ms: since_1970(not_before),
        })
    }

    async fn claim(&mut self, until_unix_ms: u64) -> Result<()> {
        let until = i64::try_from(until_unix_ms).map_err(|_| ServiceError::Unknown)?;
        let list = unread_logs(&*self.repairer.kv);
        let claimed = list.claim(&self.current()?.source, until).await?;
        self.current_mut()?.source = claimed;
        Ok(())
    }

    async fn look(&mut self) -> Result<SourceCondition> {
        self.read_active().await?;
        let current = self.current_mut()?;
        current.cause = current.unread().next_cause().cloned();
        Ok(current.unread().condition(current.active_seq()))
    }

    /// An error means that a provider may have been paid. If the gateway refuses the question, it was not.
    async fn ask(&mut self) -> Result<RepairAnswer> {
        let current = self.current()?;
        let (cause, active) = (current.cause()?, current.active()?);
        let refusal = current.refusal.as_ref();
        let question = match question(current.unread(), cause, &active.program, refusal) {
            Ok(question) => question,
            Err(reason) => {
                self.current_mut()?.problem = reason;
                return Ok(RepairAnswer::SeesNoRepair);
            }
        };
        let outcome = match self.repairer.models.complete(&question).await {
            Err(error) if error.kind == ErrorKind::Permanent => {
                tracing::error!(%error, "alarm: a question about a parser was refused");
                return Ok(RepairAnswer::NotAsked);
            }
            outcome => outcome?,
        };
        let current = self.current_mut()?;
        current.proposal = None;
        let answer = match outcome {
            ModelOutcome::NoUsableModel { .. } => return Ok(RepairAnswer::NotAsked),
            ModelOutcome::Failed { reason, .. } => {
                current.problem = format!("a model gave no answer: {}", reason.as_str());
                return Ok(RepairAnswer::Nothing);
            }
            ModelOutcome::Completed { output, .. } => read_answer(output),
        };
        Ok(match answer {
            Some(Answer::Propose(proposal)) => {
                current.proposal = Some(proposal);
                RepairAnswer::Proposes
            }
            Some(Answer::GiveUp { reason }) => {
                current.problem = reason;
                RepairAnswer::SeesNoRepair
            }
            None => {
                current.problem = "nobody can read the answer of the model".to_owned();
                RepairAnswer::Nothing
            }
        })
    }

    async fn try_out(&mut self) -> Result<ProposalVerdict> {
        let current = self.current()?;
        let proposal = current.proposal.clone().ok_or(ServiceError::Unknown)?;
        let promoter = &self.repairer.promoter;
        let samples = &current.cause()?.samples;
        let problem = match proposal.tests(&promoter.sandbox, samples).await? {
            Err(problem) => problem,
            Ok(new_tests) => {
                let candidate = Candidate {
                    source_id: current.unread().source_id.clone(),
                    program: proposal.program.clone(),
                    new_tests,
                    written_by_ai: true,
                };
                let report = promoter.promote(&candidate).await?;
                if report.promotion_seq.is_some() {
                    return Ok(ProposalVerdict::Promoted);
                }
                failed_checks(&report)
            }
        };
        let current = self.current_mut()?;
        current.problem = format!("the last proposal was refused: {problem}");
        current.refusal = Some(Refusal {
            program: proposal.program,
            problem,
        });
        Ok(ProposalVerdict::Refused)
    }

    /// The parser that is active now gets the raw files, also if it is newer than the one that the program saw.
    async fn replay(&mut self) -> Result<()> {
        self.read_active().await?;
        let current = self.current()?;
        let UnreadLogs {
            source_id,
            oldest_seq,
            ..
        } = current.unread();
        let versions = *oldest_seq..current.active_seq();
        let promoter = &self.repairer.promoter;
        let count = promoter.replay_unread(source_id, versions).await?;
        self.current_mut()?.raw_files_read_again = count;
        Ok(())
    }

    /// Alerts leave the system, so they hold no text from logs or models.
    async fn tell(&self, news: RepairNews) -> Result<()> {
        let current = self.current()?;
        let source = current.unread().source_id.as_str();
        let (severity, title, body) = match news {
            RepairNews::OldLogsAreReadAgain => {
                let active = current.active()?;
                let author = match active.written_by_ai {
                    Some(true) => "AI wrote it, and it passed all checks. You can go back to an older version.",
                    _ => "A person put it live.",
                };
                let (version, count) = (active.promotion_seq, current.raw_files_read_again);
                (
                    Severity::Low,
                    format!("{source} has a new parser"),
                    format!(
                        "Version {version} is active. {author} Raw files with logs that older versions could not \
                         read, which are read again now: {count}."
                    ),
                )
            }
            RepairNews::APersonIsNeeded => (
                Severity::Medium,
                format!("Some logs of {source} cannot be read"),
                "AI could not repair the parser. The logs are kept until a person changes it. The page of the \
                 source shows the error."
                    .to_owned(),
            ),
        };
        let alert = Alert {
            schema_version: version_1(),
            trace_id: current.unread().trace_id.clone(),
            alert_id: Id::try_from(Uuid::new_v4().to_string()).expect("hex digits and hyphens"),
            kind: AlertKind::ParserRepair,
            severity,
            title: to_text(title),
            body: to_text(body),
            link: None,
            created_at: self.repairer.clock.now(),
        };
        let message = serde_json::to_string(&alert).expect("contract records are valid JSON");
        Ok(self.repairer.alerts.send(&message).await?)
    }

    async fn give_up(&self) -> Result<()> {
        let current = self.current()?;
        let fingerprint = &current.cause()?.fingerprint;
        let note = |newest: UnreadLogs| Some(newest.given_up_on(fingerprint, &current.problem));
        self.settle(note).await
    }

    async fn close(&self) -> Result<()> {
        let active_seq = self.current()?.active_seq();
        self.settle(|newest: UnreadLogs| newest.after_replay_with(active_seq))
            .await
    }

    async fn settle(&self, rest: impl Fn(UnreadLogs) -> Option<UnreadLogs> + Sync) -> Result<()> {
        let source_id = self.current()?.unread().source_id.as_str();
        let list = unread_logs(&*self.repairer.kv);
        Ok(list.settle(source_id, rest).await?)
    }

    async fn read_active(&mut self) -> Result<()> {
        let key = kv_keys::active_parser(&self.current()?.unread().source_id);
        let active = find_record(&*self.repairer.kv, &key).await?;
        self.current_mut()?.active = active;
        Ok(())
    }

    fn current(&self) -> Result<&Current> {
        self.current.as_ref().ok_or(ServiceError::Unknown)
    }

    fn current_mut(&mut self) -> Result<&mut Current> {
        self.current.as_mut().ok_or(ServiceError::Unknown)
    }
}

impl Current {
    fn unread(&self) -> &UnreadLogs {
        &self.source.about
    }

    fn cause(&self) -> Result<&Cause> {
        self.cause.as_ref().ok_or(ServiceError::Unknown)
    }

    fn active(&self) -> Result<&ActiveParser> {
        self.active.as_ref().ok_or(ServiceError::Unknown)
    }

    /// 0 if the source has no parser.
    fn active_seq(&self) -> u64 {
        let active = self.active.as_ref();
        active.map_or(0, |parser| parser.promotion_seq.get())
    }
}

fn failed_checks(report: &PromotionReport) -> String {
    let failed = report.checks.iter().filter(|check| !check.passed);
    let failed = failed.map(|check| format!("{}: {}", check.check, check.details));
    failed.collect::<Vec<_>>().join("\n")
}

fn to_text(text: String) -> NonEmptyText {
    text.parse().expect("it is not empty")
}

fn since_1970(unix_ms: i64) -> u64 {
    u64::try_from(unix_ms).unwrap_or(0)
}
