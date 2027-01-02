use std::collections::BTreeMap;
use std::sync::Arc;

use async_trait::async_trait;
use serde_json::{Map, Value};
use siem_contracts::decisions::{DecisionProgram, ModelDecision, ModelFacts, ModelSelection};
use siem_contracts::interfaces::{Budget, Clock, Kv, KvKey, ModelGateway, Payment, Queue, Secrets};
use siem_contracts::settings::find_record;
use siem_contracts::{
    Alert, AlertKind, ErrorKind, Id, InterfaceError, Microusd, ModelOutcome, ModelRequest,
    ModelTask, NonEmptyText, RegisteredModel, Result, SchemaVersion, Severity, SpendContext,
    TaskAssignment, Timestamp, kv_keys,
};

use crate::selection::{Candidate, facts};
use crate::{ModelProvider, ProviderAnswer, Question, Usage};

/// Longer than the day that a note is about.
const TWO_DAYS_MS: i64 = 48 * 60 * 60 * 1000;

/// Asks the models that people registered and assigned to tasks. The proved program V8 chooses.
pub struct RegisteredModels {
    pub kv: Arc<dyn Kv>,
    pub secrets: Arc<dyn Secrets>,
    /// By the name in [`RegisteredModel::provider`].
    pub providers: BTreeMap<String, Arc<dyn ModelProvider>>,
    pub program: Arc<dyn DecisionProgram<ModelSelection>>,
    pub budget: Arc<dyn Budget>,
    pub alerts: Arc<dyn Queue>,
    pub clock: Arc<dyn Clock>,
}

#[async_trait]
impl ModelGateway for RegisteredModels {
    async fn complete(&self, request: &ModelRequest) -> Result<ModelOutcome> {
        let candidates = self.candidates(request).await?;
        let outcome = self.ask_the_first_that_answers(request, candidates).await?;
        if let ModelOutcome::NoUsableModel { reason } = &outcome {
            self.alert_about_skipped_work(request, reason).await?;
        }
        Ok(outcome)
    }

    async fn can_ask(&self, request: &ModelRequest) -> Result<bool> {
        let candidates = self.candidates(request).await?;
        let facts = facts(request, &Question::new(request), &candidates);
        let decision = self.program.ask(&facts).await.map_err(retryable)?;
        let is_possible = decision != ModelDecision::NoUsableModel;
        if !is_possible {
            let reason = why_no_model(request.purpose);
            self.alert_about_skipped_work(request, &reason).await?;
        }
        Ok(is_possible)
    }
}

impl RegisteredModels {
    async fn candidates(&self, request: &ModelRequest) -> Result<Vec<Candidate>> {
        let mut candidates = self.assigned(request.purpose).await?;
        // One model can be registered twice, under two names.
        candidates.retain(|it| Some(&it.model.model_id) != request.not_by.as_ref());
        Ok(candidates)
    }

    async fn assigned(&self, task: ModelTask) -> Result<Vec<Candidate>> {
        let key = kv_keys::task_assignment(task);
        let Some(assignment) = find_record::<TaskAssignment>(&*self.kv, &key).await? else {
            return Ok(Vec::new());
        };
        let mut candidates = Vec::new();
        for name in [Some(assignment.primary), assignment.fallback]
            .into_iter()
            .flatten()
        {
            if let Some(model) = find_record(&*self.kv, &kv_keys::model(&name)).await? {
                candidates.push(Candidate {
                    model,
                    is_down: false,
                });
            }
        }
        Ok(candidates)
    }

    /// Ends, because the program never chooses a model that is down.
    pub(crate) async fn ask_the_first_that_answers(
        &self,
        request: &ModelRequest,
        mut candidates: Vec<Candidate>,
    ) -> Result<ModelOutcome> {
        let question = Question::new(request);
        let mut why_down = Vec::new();
        let mut lost = Microusd(0);
        loop {
            let facts = ModelFacts {
                max_cost_microusd: request
                    .max_cost_microusd
                    .saturating_sub(*lost)
                    .saturating_sub(*question.most_for_searches()),
                ..facts(request, &question, &candidates)
            };
            let chosen = match self.program.ask(&facts).await.map_err(retryable)? {
                ModelDecision::Use { index } => candidates.get_mut(index as usize),
                ModelDecision::NoUsableModel => {
                    return Ok(ModelOutcome::NoUsableModel {
                        reason: why_no_model(request.purpose),
                    });
                }
                ModelDecision::TooExpensive if why_down.is_empty() => {
                    return Err(InterfaceError::new(
                        ErrorKind::Permanent,
                        "the call could cost more than its limit",
                    ));
                }
                // What is left of the money may not be enough for the other model.
                ModelDecision::TooExpensive | ModelDecision::AllDown => {
                    return Err(retryable(why_down.join("; ")));
                }
            };
            let candidate =
                chosen.ok_or_else(|| retryable("the program chose an unknown model"))?;
            match self
                .ask(&candidate.model, &request.context, &question)
                .await?
            {
                Attempt::Finished(outcome) => return Ok(with_lost_money(outcome, lost)),
                Attempt::Down { reason, cost } => {
                    lost = Microusd(lost.saturating_add(*cost));
                    why_down.push(format!("{}: {reason}", candidate.model.name.as_str()));
                    candidate.is_down = true;
                }
            }
        }
    }

    /// Every payment is recorded before anybody hears of the answer.
    async fn ask(
        &self,
        model: &RegisteredModel,
        context: &SpendContext,
        question: &Question,
    ) -> Result<Attempt> {
        let Some(provider) = self.providers.get(model.provider.as_str()) else {
            return Ok(Attempt::unpaid("nobody can reach this provider"));
        };
        let credential = match self.secrets.get(&model.credential_ref).await {
            Err(error) if error.kind == ErrorKind::NotFound => {
                return Ok(Attempt::unpaid("its credential is missing"));
            }
            found => found?,
        };
        Ok(match provider.ask(model, &credential, question).await {
            ProviderAnswer::Output {
                output,
                pages,
                usage,
            } => {
                let cost_microusd = self.record(context, model, usage).await;
                Attempt::Finished(match mismatch(&question.output_schema, &output) {
                    None => ModelOutcome::Completed {
                        model_id: model.model_id.clone(),
                        output,
                        pages,
                        cost_microusd,
                    },
                    Some(reason) => failed(&reason, cost_microusd),
                })
            }
            ProviderAnswer::NoOutput { reason, usage } => {
                let cost_microusd = self.record(context, model, usage).await;
                Attempt::Finished(failed(&reason, cost_microusd))
            }
            ProviderAnswer::Down { reason } => Attempt::unpaid(&reason),
            ProviderAnswer::Lost { reason } => {
                let most = Usage {
                    input_tokens: question.most_input_tokens().into(),
                    output_tokens: question.max_output_tokens.into(),
                    searches: question
                        .web
                        .as_ref()
                        .map_or(0, |web| web.max_searches.into()),
                };
                let cost = self.record(context, model, most).await;
                Attempt::Down { reason, cost }
            }
        })
    }

    /// The money is spent already, so a failure here must not lose the answer.
    async fn record(
        &self,
        context: &SpendContext,
        model: &RegisteredModel,
        usage: Usage,
    ) -> Microusd {
        let cost = usage.cost(model);
        let payment = Payment {
            cost,
            model_name: Some(model.name.clone()),
        };
        if let Err(error) = self.budget.record(context, &payment).await {
            tracing::error!(model = model.name.as_str(), cost = *cost, %error, "alarm: a cost was not recorded");
        }
        cost
    }

    /// Once a day for each task, because work that waits asks every few seconds. If a note is lost, the alert goes
    /// out again with the same ID, and no channel shows it twice.
    async fn alert_about_skipped_work(
        &self,
        request: &ModelRequest,
        reason: &NonEmptyText,
    ) -> Result<()> {
        let now = self.clock.now();
        let task = request.purpose;
        let id = format!(
            "no-model-{}-{}",
            task.to_string().replace('_', "-"),
            day_of(&now)
        );
        let note = KvKey {
            partition: "skipped_work".into(),
            sort: id.clone(),
        };
        if find_record::<Timestamp>(&*self.kv, &note).await?.is_some() {
            return Ok(());
        }
        let told_at = serde_json::to_string(&now).expect("a time is valid JSON");
        let expires_at = now.unix_ms().map_or(0, |now| now + TWO_DAYS_MS);
        let expires_at = Timestamp::from_unix_ms(expires_at).map_err(retryable)?;
        let body = format!(
            "{}. This work is skipped until a person assigns one.",
            reason.as_str()
        );
        let alert = Alert {
            schema_version: SchemaVersion::try_from(1).expect("version 1 exists"),
            trace_id: request.context.trace_id.clone(),
            alert_id: Id::try_from(id).expect("short, and without other characters"),
            kind: AlertKind::WorkSkipped,
            severity: Severity::High,
            title: format!("No AI model for {task}")
                .parse()
                .expect("it is not empty"),
            body: body.parse().expect("it is not empty"),
            link: None,
            created_at: now,
        };
        let message = serde_json::to_string(&alert).expect("an alert is valid JSON");
        self.alerts.send(&message).await?;
        let noted = self.kv.put_if_absent(&note, &told_at, Some(&expires_at));
        match noted.await {
            Err(error) if error.kind != ErrorKind::Conflict => Err(error),
            _ => Ok(()),
        }
    }
}

enum Attempt {
    Finished(ModelOutcome),
    Down {
        reason: String,
        /// An answer that was lost on the way may have cost this much.
        cost: Microusd,
    },
}

impl Attempt {
    fn unpaid(reason: &str) -> Self {
        Self::Down {
            reason: reason.to_owned(),
            cost: Microusd(0),
        }
    }
}

fn why_no_model(task: ModelTask) -> NonEmptyText {
    let reason = format!("No model that is assigned to {task} can be used");
    reason.parse().expect("it is not empty")
}

/// The caller hears of all that the call cost, also for a model that was asked before.
fn with_lost_money(mut outcome: ModelOutcome, lost: Microusd) -> ModelOutcome {
    if let ModelOutcome::Completed { cost_microusd, .. }
    | ModelOutcome::Failed { cost_microusd, .. } = &mut outcome
    {
        *cost_microusd = Microusd(cost_microusd.saturating_add(*lost));
    }
    outcome
}

fn failed(reason: &str, cost_microusd: Microusd) -> ModelOutcome {
    let reason = NonEmptyText::try_from(reason)
        .unwrap_or_else(|_| "no reason was given".parse().expect("it is not empty"));
    ModelOutcome::Failed {
        reason,
        cost_microusd,
    }
}

/// Says where, and not what the model wrote, because that could repeat a log.
fn mismatch(schema: &Map<String, Value>, output: &Map<String, Value>) -> Option<String> {
    let validator = match jsonschema::validator_for(&Value::Object(schema.clone())) {
        Ok(validator) => validator,
        Err(_) => return Some("the schema of the output is not valid".to_owned()),
    };
    let output = Value::Object(output.clone());
    let error = validator.iter_errors(&output).next()?;
    let place = error.instance_path().to_string();
    Some(format!(
        "the output does not match the schema at \"{place}\""
    ))
}

/// Such as 2026-12-29.
fn day_of(time: &Timestamp) -> &str {
    time.split('T').next().expect("a split has a first part")
}

fn retryable(reason: impl ToString) -> InterfaceError {
    InterfaceError::new(ErrorKind::Retryable, reason.to_string())
}
