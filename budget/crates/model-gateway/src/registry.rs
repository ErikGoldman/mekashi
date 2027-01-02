use serde_json::{Map, json};
use siem_contracts::decisions::{ModelCandidate, ModelDecision, ModelFacts};
use siem_contracts::interfaces::Kv;
use siem_contracts::settings::{all_records, find_record};
use siem_contracts::{
    ErrorKind, Id, InterfaceError, Microusd, ModelInput, ModelOutcome, ModelRequest, ModelTask,
    NonEmptyText, PreviousAssignment, RegisteredModel, Result, SchemaVersion, SettingEditor,
    SettingName, SpendContext, Stage, TaskAssignment, TraceId, kv_keys, protected_address,
};
use uuid::Uuid;

use crate::RegisteredModels;
use crate::selection::{Candidate, abilities, task as task_of};

/// Every model, in the order of their names.
pub async fn models(kv: &dyn Kv) -> Result<Vec<RegisteredModel>> {
    all_records(kv, kv_keys::MODELS).await
}

pub async fn assignments(kv: &dyn Kv) -> Result<Vec<TaskAssignment>> {
    all_records(kv, kv_keys::TASK_ASSIGNMENTS).await
}

/// Refuses an endpoint without encryption. The secret that the model names must exist already. A change counts from the next call on.
pub async fn save_model(editor: &SettingEditor<'_>, model: &RegisteredModel) -> Result<()> {
    protected_address(&model.endpoint)?;
    let key = kv_keys::model(&model.name);
    editor.save(SettingName::RegisteredModel, &key, model).await
}

pub struct NewAssignment {
    pub task: ModelTask,
    pub primary: NonEmptyText,
    pub fallback: Option<NonEmptyText>,
}

#[derive(Debug, thiserror::Error)]
pub enum AssignmentError {
    #[error("There is no model {model}")]
    Unknown { model: String },
    #[error("{model} cannot do {task}: {why}")]
    CannotDoIt {
        model: String,
        task: ModelTask,
        why: &'static str,
    },
    #[error("{model} did not answer the test question: {why}")]
    NoAnswer { model: String, why: String },
    #[error("Nothing was assigned to {task} before")]
    NoPrevious { task: ModelTask },
    #[error(transparent)]
    Interface(#[from] InterfaceError),
}

type Checked<T> = std::result::Result<T, AssignmentError>;

impl RegisteredModels {
    /// Assigns the models only if each can do the task and answers a test question. That question costs a
    /// little, and no log content goes with it.
    pub async fn assign(&self, editor: &SettingEditor<'_>, new: NewAssignment) -> Checked<()> {
        for name in [Some(&new.primary), new.fallback.as_ref()]
            .into_iter()
            .flatten()
        {
            self.check(new.task, name).await?;
        }
        let key = kv_keys::task_assignment(new.task);
        let before: Option<TaskAssignment> = find_record(&*self.kv, &key).await?;
        let assignment = TaskAssignment {
            schema_version: SchemaVersion::try_from(1).expect("version 1 exists"),
            task: new.task,
            primary: new.primary,
            fallback: new.fallback,
            previous: before.map(|before| PreviousAssignment {
                primary: before.primary,
                fallback: before.fallback,
            }),
        };
        editor
            .save(SettingName::TaskAssignment, &key, &assignment)
            .await?;
        tracing::info!(task = %new.task, primary = assignment.primary.as_str(), "assigned a model");
        Ok(())
    }

    /// Goes back to what was assigned before, after the same checks.
    pub async fn restore(&self, editor: &SettingEditor<'_>, task: ModelTask) -> Checked<()> {
        let key = kv_keys::task_assignment(task);
        let current: Option<TaskAssignment> = find_record(&*self.kv, &key).await?;
        let previous = current
            .and_then(|current| current.previous)
            .ok_or(AssignmentError::NoPrevious { task })?;
        let new = NewAssignment {
            task,
            primary: previous.primary,
            fallback: previous.fallback,
        };
        self.assign(editor, new).await
    }

    async fn check(&self, task: ModelTask, name: &NonEmptyText) -> Checked<()> {
        let Some(model) = find_record(&*self.kv, &kv_keys::model(name)).await? else {
            let model = name.to_string();
            return Err(AssignmentError::Unknown { model });
        };
        self.check_abilities(task, &model).await?;
        self.check_that_it_answers(task, model).await
    }

    /// Asks V8 about a perfect model with one ability of the real one at a time. So the rule is only there,
    /// and the answer still says what is missing.
    async fn check_abilities(&self, task: ModelTask, model: &RegisteredModel) -> Checked<()> {
        let perfect = ModelCandidate {
            enabled: true,
            may_receive_log_content: true,
            has_structured_output: true,
            has_tool_use: true,
            is_down: false,
            context_limit_tokens: u32::MAX,
            input_microusd_per_million_tokens: 0,
            output_microusd_per_million_tokens: 0,
        };
        let real = abilities(model);
        for (candidate, why) in [
            (
                ModelCandidate {
                    enabled: real.enabled,
                    ..perfect.clone()
                },
                "it is not enabled",
            ),
            (
                ModelCandidate {
                    may_receive_log_content: real.may_receive_log_content,
                    ..perfect.clone()
                },
                "it may not receive log content",
            ),
            (
                ModelCandidate {
                    has_structured_output: real.has_structured_output,
                    ..perfect.clone()
                },
                "it has no structured output",
            ),
            (
                ModelCandidate {
                    has_tool_use: real.has_tool_use,
                    ..perfect.clone()
                },
                "it cannot use tools",
            ),
        ] {
            let facts = ModelFacts {
                task: task_of(task),
                input_tokens: 1,
                output_tokens: 1,
                max_cost_microusd: 0,
                models: vec![candidate],
            };
            let decision = self.program.ask(&facts).await.map_err(|failure| {
                InterfaceError::new(ErrorKind::Retryable, failure.to_string())
            })?;
            if decision != (ModelDecision::Use { index: 0 }) {
                let model = model.name.to_string();
                return Err(AssignmentError::CannotDoIt { model, task, why });
            }
        }
        Ok(())
    }

    async fn check_that_it_answers(&self, task: ModelTask, model: RegisteredModel) -> Checked<()> {
        let name = model.name.to_string();
        let candidate = Candidate {
            model,
            is_down: false,
        };
        let answer = self
            .ask_the_first_that_answers(&test_question(task), vec![candidate])
            .await;
        let why = match answer {
            Ok(ModelOutcome::Completed { .. }) => return Ok(()),
            Ok(ModelOutcome::Failed { reason, .. } | ModelOutcome::NoUsableModel { reason }) => {
                reason.to_string()
            }
            Err(error) => error.to_string(),
        };
        Err(AssignmentError::NoAnswer { model: name, why })
    }
}

fn test_question(task: ModelTask) -> ModelRequest {
    let schema = json!({
        "type": "object",
        "properties": { "ready": { "type": "boolean" } },
        "required": ["ready"],
        "additionalProperties": false,
    });
    let one_dollar = Microusd(1_000_000);
    ModelRequest {
        context: SpendContext {
            request_id: Id::try_from(Uuid::new_v4().to_string()).expect("hex digits and hyphens"),
            trace_id: TraceId::try_from(Uuid::new_v4().simple().to_string()).expect("hex digits"),
            stage: Stage::Console,
            source_id: None,
        },
        purpose: task,
        input: ModelInput {
            instructions: "This is a test of the connection. Answer that you are ready."
                .parse()
                .expect("it is not empty"),
            untrusted: Vec::new(),
        },
        output_schema: serde_json::from_value::<Map<_, _>>(schema).expect("it is an object"),
        max_output_tokens: 2_000.try_into().expect("it is not zero"),
        max_cost_microusd: one_dollar,
        web: None,
        not_by: None,
    }
}
