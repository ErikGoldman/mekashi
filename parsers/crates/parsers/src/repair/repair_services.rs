use async_trait::async_trait;
use siem_contracts::decisions::{
    ProposalReview, ProposalVerdict, RepairAnswer, RepairNews, Repairing, RepairingCall,
    RepairingReply, Services, SourceCondition,
};
use siem_contracts::settings::find_record;
use siem_contracts::{
    ActiveParser, Alert, AlertKind, ErrorKind, Id, InterfaceError, ModelOutcome, NonEmptyText,
    ParserProposal, Severity, kv_keys,
};
use uuid::Uuid;

use super::ParserRepairer;
use super::proposal::{Answer, Proposal, read_answer};
use super::question::{Material, Refusal, question};
use super::review::{Exchange, Opinion, read_opinion, review_question};
use super::unread::{Cause, UnreadLogs, WaitingSource, unread_logs};
use crate::event_times::is_about_time;
use crate::parse_services::version_1;
use crate::promotion::{Candidate, CheckReport, PromotionError};
use crate::proposals::{automatic_from, keep_for_a_person};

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
    /// The model that wrote the proposal.
    author: Option<NonEmptyText>,
    /// The proposal, once it passed all checks.
    candidate: Option<Candidate>,
    /// What the reviewer said about the candidate.
    opinion: Option<Opinion>,
    /// What it objected to last.
    objections: Option<String>,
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
            RepairingCall::Check => return self.check().await.map(RepairingReply::Verdict),
            RepairingCall::Review => return self.review().await.map(RepairingReply::Reviewed),
            RepairingCall::Publish => return self.publish().await,
            RepairingCall::Keep => self.keep().await?,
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
            author: None,
            candidate: None,
            opinion: None,
            objections: None,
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
        let refusal = current.refusal.as_ref();
        let question = match question(current.unread(), &current.material()?, refusal) {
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
        (current.proposal, current.candidate, current.opinion) = (None, None, None);
        let answer = match outcome {
            ModelOutcome::NoUsableModel { .. } => return Ok(RepairAnswer::NotAsked),
            ModelOutcome::Failed { reason, .. } => {
                current.problem = format!("a model gave no answer: {}", reason.as_str());
                return Ok(RepairAnswer::Nothing);
            }
            ModelOutcome::Completed {
                output, model_id, ..
            } => {
                current.author = Some(model_id);
                read_answer(output)
            }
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

    async fn check(&mut self) -> Result<ProposalVerdict> {
        let current = self.current()?;
        let proposal = current.proposal.clone().ok_or(ServiceError::Unknown)?;
        let promoter = &self.repairer.promoter;
        let settings = promoter.settings_of(&current.unread().source_id).await?;
        let tests = proposal.tests(&promoter.sandbox, current.cause()?, &settings);
        let checked = match tests.await? {
            Err(problem) => Err(problem),
            Ok(new_tests) => {
                let candidate = Candidate {
                    source_id: current.unread().source_id.clone(),
                    program: proposal.program.clone(),
                    new_tests,
                    written_by_ai: true,
                };
                let checks = promoter.check(&candidate).await?;
                match checks.iter().all(|check| check.passed) {
                    true => Ok(candidate),
                    false => Err(failed_checks(&checks)),
                }
            }
        };
        let current = self.current_mut()?;
        match checked {
            Ok(candidate) => {
                current.candidate = Some(candidate);
                Ok(ProposalVerdict::Passes)
            }
            Err(problem) => {
                current.refuse(proposal.program, problem);
                Ok(ProposalVerdict::Fails)
            }
        }
    }

    /// Without a review the proposal waits for a person, so nothing that was paid for is lost.
    async fn review(&mut self) -> Result<ProposalReview> {
        let current = self.current()?;
        let question = review_question(
            current.unread(),
            &current.material()?,
            current.candidate()?,
            current.exchange().as_ref(),
            current.author.as_ref().ok_or(ServiceError::Unknown)?,
        );
        let opinion = match self.repairer.models.complete(&question).await {
            Ok(ModelOutcome::Completed { output, .. }) => read_opinion(output),
            Ok(ModelOutcome::Failed { .. } | ModelOutcome::NoUsableModel { .. }) => None,
            Err(error) => {
                tracing::warn!(%error, "nobody could review a parser");
                None
            }
        };
        let source_id = current.unread().source_id.clone();
        let needed = automatic_from(&*self.repairer.kv, &source_id).await?.into();
        let current = self.current_mut()?;
        current.opinion = opinion;
        Ok(match &current.opinion {
            None => ProposalReview::None,
            Some(Opinion::Agree { confidence, .. }) => ProposalReview::Agrees {
                confidence: (*confidence).into(),
                needed,
            },
            Some(objection @ Opinion::Object { .. }) => {
                let objections = objection.as_review().remarks;
                let program = current.candidate()?.program.clone();
                current.objections = Some(objections.clone());
                current.refuse(program, format!("another model objects:\n{objections}"));
                ProposalReview::Objects
            }
        })
    }

    /// Not done if the parser that the proposal was made from is not active any more. The next repair looks again.
    async fn publish(&mut self) -> Result<RepairingReply> {
        let reviewed_against = self.current()?.active_seq();
        self.read_active().await?;
        let current = self.current()?;
        if current.active_seq() != reviewed_against {
            return Ok(RepairingReply::NotDone);
        }
        let promoter = &self.repairer.promoter;
        let report = promoter.promote(current.candidate()?, None).await?;
        Ok(match report.promotion_seq {
            Some(_) => RepairingReply::Done,
            None => RepairingReply::NotDone,
        })
    }

    async fn keep(&mut self) -> Result<()> {
        let current = self.current()?;
        let unread = current.unread();
        let candidate = current.candidate()?.clone();
        let proposal = ParserProposal {
            schema_version: version_1(),
            trace_id: unread.trace_id.clone(),
            source_id: candidate.source_id,
            fingerprint: current.cause()?.fingerprint.clone(),
            replaces_seq: current.active()?.promotion_seq,
            program: candidate.program,
            new_tests: candidate.new_tests,
            review: current.opinion.as_ref().map(Opinion::as_review),
            proposed_at: self.repairer.clock.now(),
        };
        keep_for_a_person(&*self.repairer.kv, &proposal).await?;
        self.current_mut()?.problem = "AI wrote a repair, and a person decides about it".to_owned();
        Ok(())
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
                    _ if active.only_settings_changed == Some(true) => {
                        "The program is the same, and a person changed the settings for its events."
                    }
                    Some(true) => "AI wrote it, and it passed all checks. You can go back to an older version.",
                    _ => "A person put it live.",
                };
                let (version, count) = (active.promotion_seq, current.raw_files_read_again);
                (
                    Severity::Low,
                    format!("{source} has a new version of its parser"),
                    format!(
                        "Version {version} is active. {author} Raw files with logs that older versions could not \
                         read, which are read again now: {count}."
                    ),
                )
            }
            RepairNews::APersonIsNeeded if is_about_time(&current.cause()?.error) => (
                Severity::Medium,
                format!("Some logs of {source} have a time that cannot be right"),
                "AI could not find a mistake of the parser, so the logs may really say that. They are kept until a \
                 person decides. The page of the source shows the times and the machines. You can allow older logs, use \
                 the time of arrival, or change the parser."
                    .to_owned(),
            ),
            RepairNews::APersonIsNeeded => (
                Severity::Medium,
                format!("Some logs of {source} cannot be read"),
                "AI could not repair the parser. The logs are kept until a person changes it. The page of the \
                 source shows the error."
                    .to_owned(),
            ),
            RepairNews::AParserWaitsForAPerson => {
                let review = match current.opinion.as_ref().map(Opinion::as_review) {
                    None => "No other model could review it.".to_owned(),
                    Some(review) if review.agrees => {
                        format!("Another model agrees, with {} confidence.", review.confidence)
                    }
                    Some(_) => "Another model still objects to it.".to_owned(),
                };
                (
                    Severity::Medium,
                    format!("A new parser for {source} waits for you"),
                    format!(
                        "Some logs of {source} cannot be read. AI wrote a parser that reads them, and it passed all \
                         checks. {review} Accept or reject it on the page of the source. The logs are kept until then."
                    ),
                )
            }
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

    fn material(&self) -> Result<Material<'_>> {
        Ok(Material {
            cause: self.cause()?,
            program: &self.active()?.program,
        })
    }

    fn candidate(&self) -> Result<&Candidate> {
        self.candidate.as_ref().ok_or(ServiceError::Unknown)
    }

    /// None if the reviewer has not objected so far.
    fn exchange(&self) -> Option<Exchange> {
        let answer = self.proposal.as_ref()?.answer_to_reviewer.clone();
        let objections = self.objections.clone()?;
        Some(Exchange { objections, answer })
    }

    /// The next question to the author says why.
    fn refuse(&mut self, program: NonEmptyText, problem: String) {
        self.problem = format!("the last proposal was refused: {problem}");
        self.refusal = Some(Refusal { program, problem });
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

fn failed_checks(checks: &[CheckReport]) -> String {
    let failed = checks.iter().filter(|check| !check.passed);
    let failed = failed.map(|check| format!("{}: {}", check.check, check.details));
    failed.collect::<Vec<_>>().join("\n")
}

fn to_text(text: String) -> NonEmptyText {
    text.parse().expect("it is not empty")
}

fn since_1970(unix_ms: i64) -> u64 {
    u64::try_from(unix_ms).unwrap_or(0)
}
