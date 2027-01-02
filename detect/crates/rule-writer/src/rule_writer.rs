use std::sync::Arc;

use detect::{
    MAX_MATCHES_A_DAY, NotImported, Rule, RuleBook, RuleTests, RuleTrials, Trial, TrialError,
    fields_of, names_for_sigma, read_sigma_rule,
};
use parsers::{LogReader, Sandbox};
use serde::{Deserialize, Serialize};
use siem_contracts::interfaces::ModelGateway;
use siem_contracts::{
    Event, InterfaceError, Microusd, ModelOutcome, ModelRequest, NonEmptyText, SourceId,
};

use crate::examples::{first_failure, tests_from};
use crate::proposal::{ModelAnswer, Proposal, read_answer};
use crate::question::{Material, Refusal, question};
use crate::samples::different_events;

/// Each question can cost a dollar at most.
const MAX_QUESTIONS: usize = 4;
const MAX_WISH_CHARACTERS: usize = 2_000;
const MAX_SIGMA_BYTES: usize = 20_000;

/// What a person wants to find.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RuleWish {
    pub source_id: SourceId,
    /// In their own words.
    pub wish: NonEmptyText,
    /// A rule in the Sigma format that should become another one.
    pub change: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct Answer {
    pub cost_microusd: Microusd,
    pub draft: Draft,
}

#[derive(Debug, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Draft {
    /// It passed all checks, and nobody has saved it.
    Rule {
        sigma: String,
        explanation: String,
        misses: String,
        /// It passes them. They are saved with it.
        tests: RuleTests,
        trial: Box<Trial>,
    },
    /// The model says that these logs cannot show it.
    GaveUp { reason: String },
    /// No rule passed the checks. A person may still be able to use the last one.
    Failed {
        sigma: Option<String>,
        problem: String,
    },
}

#[derive(Debug, thiserror::Error)]
pub enum WriteError {
    #[error("nobody has said yet what Sigma rules call the fields of {0}")]
    NoNames(SourceId),
    #[error("{0} has no parser")]
    NoParser(SourceId),
    #[error("{0} is longer than the {1} that are allowed")]
    TooLong(&'static str, usize),
    #[error("{0}. Assign one under \"AI models\"")]
    NoModel(String),
    #[error(transparent)]
    Trial(#[from] TrialError),
}

impl From<InterfaceError> for WriteError {
    fn from(error: InterfaceError) -> Self {
        Self::Trial(error.into())
    }
}

pub struct RuleWriter {
    pub models: Arc<dyn ModelGateway>,
    pub rules: RuleBook,
    pub trials: RuleTrials,
    /// Runs the active parser on the examples.
    pub sandbox: Sandbox,
}

impl RuleWriter {
    /// Asks a model until a rule passes the checks, a few times at most. It saves nothing.
    pub async fn write(&self, wish: &RuleWish) -> Result<Answer, WriteError> {
        check_size(wish)?;
        let source_id = &wish.source_id;
        let names =
            names_for_sigma(source_id).ok_or_else(|| WriteError::NoNames(source_id.clone()))?;
        let reader = LogReader::open(&*self.rules.kv, &self.sandbox, source_id).await?;
        let reader = reader.ok_or_else(|| WriteError::NoParser(source_id.clone()))?;
        let events = self.trials.events_of_the_last_day(source_id).await?;
        let material = Material {
            names,
            parser: reader.program.clone(),
            samples: different_events(&events),
        };
        let checks = Checks {
            writer: self,
            wish,
            reader: &reader,
            events: &events,
        };
        let mut cost = Microusd(0);
        let mut refusal: Option<Refusal> = None;
        let mut problem = String::new();
        for _ in 0..MAX_QUESTIONS {
            let question = question(wish, &material, refusal.as_ref());
            let reply = self.ask(&question).await?;
            cost = Microusd(cost.saturating_add(*reply.cost));
            let proposal = match reply.answer {
                Ok(ModelAnswer::Propose(proposal)) => proposal,
                Ok(ModelAnswer::GiveUp { reason }) => {
                    return Ok(Answer::new(cost, Draft::GaveUp { reason }));
                }
                Err(unreadable) => {
                    problem = unreadable;
                    continue;
                }
            };
            match checks.run(&proposal).await? {
                Ok((tests, trial)) => {
                    return Ok(Answer::new(cost, proposal.into_rule(tests, trial)));
                }
                Err(failed) => {
                    problem.clone_from(&failed);
                    refusal = Some(Refusal {
                        sigma: proposal.sigma,
                        problem: failed,
                    });
                }
            }
        }
        let sigma = refusal.map(|it| it.sigma);
        Ok(Answer::new(cost, Draft::Failed { sigma, problem }))
    }

    async fn ask(&self, question: &ModelRequest) -> Result<Reply, WriteError> {
        match self.models.complete(question).await? {
            ModelOutcome::NoUsableModel { reason } => Err(WriteError::NoModel(reason.to_string())),
            ModelOutcome::Failed {
                reason,
                cost_microusd,
            } => Ok(Reply {
                cost: cost_microusd,
                answer: Err(reason.to_string()),
            }),
            ModelOutcome::Completed {
                output,
                cost_microusd,
                ..
            } => Ok(Reply {
                cost: cost_microusd,
                answer: read_answer(output)
                    .ok_or_else(|| "nobody can read the answer of the model".to_owned()),
            }),
        }
    }
}

struct Reply {
    cost: Microusd,
    /// The error says why there is none.
    answer: Result<ModelAnswer, String>,
}

/// What a rule of a model has to pass before a person sees it.
struct Checks<'a> {
    writer: &'a RuleWriter,
    wish: &'a RuleWish,
    reader: &'a LogReader,
    events: &'a [Event],
}

impl Checks<'_> {
    /// The inner error is for the model.
    async fn run(
        &self,
        proposal: &Proposal,
    ) -> Result<Result<(RuleTests, Trial), String>, WriteError> {
        let sigma = &proposal.sigma;
        let rule = match self.check_heading(sigma).await? {
            Ok(rule) => rule,
            Err(problem) => return Ok(Err(problem)),
        };
        let trials = &self.writer.trials;
        let tests = tests_from(&proposal.examples, self.reader, &trials.clock.now()).await?;
        let tests = match tests {
            Ok(tests) => tests,
            Err(problem) => return Ok(Err(problem)),
        };
        let results = trials.test(&rule, &tests).await?;
        if let Some(problem) = first_failure(&tests, &results) {
            return Ok(Err(problem));
        }
        let trial = trials.run_on(sigma, self.events).await?;
        Ok(match trial.matches {
            0..=MAX_MATCHES_A_DAY => Ok((tests, trial)),
            too_many => Err(describe_noise(too_many, &trial)),
        })
    }

    /// Saving a rule with the ID of another one would replace that one.
    async fn check_heading(&self, sigma: &str) -> Result<Result<Rule, String>, InterfaceError> {
        let read = |text| read_sigma_rule(text).map_err(|error: NotImported| error.to_string());
        let rule = match read(sigma) {
            Ok(rule) => rule,
            Err(problem) => return Ok(Err(problem)),
        };
        if rule.source_id != self.wish.source_id {
            return Ok(Err("it has the logsource of another source".to_owned()));
        }
        let changed = self.wish.change.as_deref().and_then(|old| read(old).ok());
        if let Some(changed) = changed {
            return Ok(match changed.rule_id == rule.rule_id {
                true => Ok(rule),
                false => Err("it has another id than the existing rule".to_owned()),
            });
        }
        let known = self.writer.rules.rules().await?;
        let is_taken = known.iter().any(|it| it.rule.rule_id == rule.rule_id);
        Ok(match is_taken {
            true => Err("another rule has this id already. Choose a new one".to_owned()),
            false => Ok(rule),
        })
    }
}

impl Proposal {
    fn into_rule(self, tests: RuleTests, trial: Trial) -> Draft {
        Draft::Rule {
            tests,
            sigma: self.sigma,
            explanation: self.explanation,
            misses: self.misses,
            trial: Box::new(trial),
        }
    }
}

impl Answer {
    fn new(cost_microusd: Microusd, draft: Draft) -> Self {
        Self {
            cost_microusd,
            draft,
        }
    }
}

fn check_size(wish: &RuleWish) -> Result<(), WriteError> {
    if wish.wish.chars().count() > MAX_WISH_CHARACTERS {
        return Err(WriteError::TooLong("the wish", MAX_WISH_CHARACTERS));
    }
    let change = wish.change.as_ref().map_or(0, String::len);
    if change > MAX_SIGMA_BYTES {
        return Err(WriteError::TooLong("the rule", MAX_SIGMA_BYTES));
    }
    Ok(())
}

fn describe_noise(matches: usize, trial: &Trial) -> String {
    let examples = trial.examples.iter().map(|it| fields_of(it).to_string());
    let examples = examples.collect::<Vec<_>>().join("\n");
    format!(
        "it would have given {matches} signals in the last 24 hours, and {MAX_MATCHES_A_DAY} are allowed. Some of the \
         events:\n{examples}"
    )
}
