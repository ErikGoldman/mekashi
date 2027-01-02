use std::sync::Arc;

use detect::{RuleTest, RuleTests, RuleTrials, TestEvent, TrialError, fields_of, read_sigma_rule};
use parsers::{LogReader, Sandbox, sample_logs};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use siem_contracts::interfaces::{Kv, ModelGateway};
use siem_contracts::settings::all_records;
use siem_contracts::test_log::test_source;
use siem_contracts::{
    ActiveParser, InterfaceError, Microusd, ModelOutcome, NonEmptyText, SourceId, WebPage, kv_keys,
};

use crate::evidence::{Evidence, Sources, check};
use crate::log_type::{LogType, LogTypeFields, description_of, fields};
use crate::proposal::{FoundLog, ModelAnswer, read_answer};
use crate::question::{Material, Refusal, question};
use crate::rule_start::start_of_rule;

/// Each one reads the web, so it is not cheap.
const MAX_QUESTIONS: usize = 2;
const MAX_WISH_CHARACTERS: usize = 1_000;

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExampleWish {
    pub source_id: SourceId,
    /// In the words of a person, such as "a user fails to log in".
    pub wish: NonEmptyText,
}

#[derive(Debug, Serialize)]
pub struct Answer {
    pub cost_microusd: Microusd,
    pub found: Found,
}

#[derive(Debug, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Found {
    Example {
        log: String,
        /// What a rule sees of it, for a test.
        events: Vec<Value>,
        evidence: Evidence,
        /// The model's own words.
        doubts: String,
        /// A rule in the Sigma format that finds it.
        rule: Option<String>,
    },
    /// This type of log never has it.
    GaveUp {
        reason: String,
    },
    Failed {
        problem: String,
    },
}

#[derive(Debug, thiserror::Error)]
pub enum GuideError {
    #[error("what you want may have {MAX_WISH_CHARACTERS} characters at most")]
    TooLong,
    #[error("{0} has no parser")]
    NoParser(String),
    #[error("{0}. Assign one to the task of finding example logs")]
    NoModel(String),
    #[error(transparent)]
    Trial(#[from] TrialError),
    #[error(transparent)]
    Interface(#[from] InterfaceError),
}

pub struct LogGuide {
    pub kv: Arc<dyn Kv>,
    pub models: Arc<dyn ModelGateway>,
    pub trials: RuleTrials,
    /// Runs the active parser on logs that nobody sent.
    pub sandbox: Sandbox,
}

impl LogGuide {
    /// Every source that has a parser and whose logs people may see.
    pub async fn log_types(&self) -> Result<Vec<LogType>, InterfaceError> {
        let parsers: Vec<ActiveParser> = all_records(&*self.kv, kv_keys::ACTIVE_PARSERS).await?;
        let sources = parsers.into_iter().map(|it| it.source_id);
        let visible = sources.filter(|source_id| *source_id != test_source());
        let mut types: Vec<LogType> = visible.map(LogType::of).collect();
        types.sort_by_key(|it| (it.logsource.is_none(), it.title.to_lowercase()));
        Ok(types)
    }

    pub async fn fields(&self, source_id: &SourceId) -> Result<LogTypeFields, InterfaceError> {
        let recent = self.trials.events_of_the_last_day(source_id).await?;
        Ok(fields(source_id, &recent))
    }

    /// What rules see of a log. A person makes the events of a test from it. The inner error is for that person.
    pub async fn read_log(
        &self,
        source_id: &SourceId,
        log: &str,
    ) -> Result<Result<Vec<Value>, String>, GuideError> {
        Ok(self.read(&self.reader(source_id).await?, log).await?)
    }

    /// Asks a model that reads the web, and checks what it says. It saves nothing.
    pub async fn find_example(&self, wish: &ExampleWish) -> Result<Answer, GuideError> {
        if wish.wish.chars().count() > MAX_WISH_CHARACTERS {
            return Err(GuideError::TooLong);
        }
        let source_id = &wish.source_id;
        let reader = self.reader(source_id).await?;
        let samples = sample_logs(source_id).unwrap_or_default();
        let material = Material {
            title: LogType::of(source_id.clone()).title,
            official_sites: description_of(source_id).map_or(&[], |it| &it.official_sites),
            parser: reader.program.clone(),
            sample: samples.first().map(|it| it.text()),
        };
        let mut cost = Microusd(0);
        let mut refusal: Option<Refusal> = None;
        let mut problem = String::new();
        for _ in 0..MAX_QUESTIONS {
            let question = question(wish, &material, refusal.as_ref());
            let (answer, pages) = match self.models.complete(&question).await? {
                ModelOutcome::NoUsableModel { reason } => {
                    return Err(GuideError::NoModel(reason.to_string()));
                }
                ModelOutcome::Failed {
                    reason,
                    cost_microusd,
                } => {
                    cost = Microusd(cost.saturating_add(*cost_microusd));
                    problem = reason.to_string();
                    continue;
                }
                ModelOutcome::Completed {
                    output,
                    pages,
                    cost_microusd,
                    ..
                } => {
                    cost = Microusd(cost.saturating_add(*cost_microusd));
                    (read_answer(output), pages)
                }
            };
            let found = match answer {
                Some(ModelAnswer::Show(found)) => found,
                Some(ModelAnswer::GiveUp { reason }) => {
                    return Ok(Answer::new(cost, Found::GaveUp { reason }));
                }
                None => {
                    "nobody can read the answer of the model".clone_into(&mut problem);
                    continue;
                }
            };
            match self.read(&reader, &found.log).await? {
                Ok(events) => {
                    let example = self.example(wish, found, events, &pages, &material).await?;
                    return Ok(Answer::new(cost, example));
                }
                Err(unreadable) => {
                    problem = format!("the parser cannot read the log: {unreadable}");
                    refusal = Some(Refusal {
                        log: found.log,
                        problem: problem.clone(),
                    });
                }
            }
        }
        Ok(Answer::new(cost, Found::Failed { problem }))
    }

    async fn example(
        &self,
        wish: &ExampleWish,
        found: FoundLog,
        events: Vec<Value>,
        pages: &[WebPage],
        material: &Material,
    ) -> Result<Found, GuideError> {
        let samples = sample_logs(&wish.source_id).unwrap_or_default();
        let samples: String = samples.iter().map(|it| it.text() + "\n").collect();
        let ours = format!("{}\n{samples}", material.parser);
        let evidence = check(
            &found,
            &Sources {
                pages,
                ours: &ours,
                official_sites: material.official_sites,
            },
        );
        let rule = events.first().and_then(|event| {
            start_of_rule(&wish.source_id, &wish.wish, event, &found.telling_values)
        });
        let rule = match rule {
            Some(rule) if self.finds(&rule, &events).await? => Some(rule),
            _ => None,
        };
        Ok(Found::Example {
            log: found.log,
            events,
            evidence,
            doubts: found.doubts,
            rule,
        })
    }

    async fn finds(&self, sigma: &str, events: &[Value]) -> Result<bool, TrialError> {
        let Ok(rule) = read_sigma_rule(sigma) else {
            return Ok(false);
        };
        let events = events.iter().map(|fields| TestEvent {
            fields: fields.clone(),
            times: 1,
        });
        let test = RuleTest {
            about: String::new(),
            events: events.collect(),
        };
        let tests = RuleTests {
            finds: vec![test],
            ignores: Vec::new(),
        };
        let results = self.trials.test(&rule, &tests).await?;
        Ok(results.iter().all(|it| it.is_passed()))
    }

    async fn reader(&self, source_id: &SourceId) -> Result<LogReader, GuideError> {
        let reader = LogReader::open(&*self.kv, &self.sandbox, source_id).await?;
        reader.ok_or_else(|| GuideError::NoParser(source_id.to_string()))
    }

    async fn read(
        &self,
        reader: &LogReader,
        log: &str,
    ) -> Result<Result<Vec<Value>, String>, InterfaceError> {
        let events = reader.read(&[log], &self.trials.clock.now()).await?;
        Ok(events.map(|events| events.iter().map(fields_of).collect()))
    }
}

impl Answer {
    fn new(cost_microusd: Microusd, found: Found) -> Self {
        Self {
            cost_microusd,
            found,
        }
    }
}
