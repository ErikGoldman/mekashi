use std::collections::BTreeMap;

use local_adapters::LocalSecrets;
use model_gateway::{NewAssignment, save_model};
use serde::{Deserialize, Serialize};
use siem_contracts::checked::Bounded;
use siem_contracts::settings::find_record;
use siem_contracts::{
    CostLogEntry, ErrorKind, InterfaceError, Microusd, ModelFeature, ModelTask, NonEmptyText,
    RegisteredModel, Result, SchemaVersion, SettingEditor, kv_keys,
};

const ANTHROPIC_ENDPOINT: &str = "https://api.anthropic.com";

/// A Claude model that a person adds on the page.
#[derive(Deserialize)]
pub struct NewModel {
    name: NonEmptyText,
    model_id: NonEmptyText,
    api_key: NonEmptyText,
    input_microusd_per_million_tokens: Microusd,
    output_microusd_per_million_tokens: Microusd,
    context_limit_tokens: Bounded<1, { u32::MAX as u64 }>,
}

/// Adds a model that no task uses and that may not receive log content yet. Refuses a name that is taken.
pub async fn add_model(
    editor: &SettingEditor<'_>,
    secrets: &LocalSecrets,
    new: NewModel,
) -> Result<()> {
    let key = kv_keys::model(&new.name);
    if find_record::<RegisteredModel>(editor.kv, &key)
        .await?
        .is_some()
    {
        let message = format!("there is already a model {}", new.name.as_str());
        return Err(InterfaceError::new(ErrorKind::Conflict, message));
    }
    let credential = format!("model-{}-key", new.name.as_str());
    secrets.put(&credential, &new.api_key).await?;
    let model = RegisteredModel {
        schema_version: SchemaVersion::try_from(1).expect("version 1 exists"),
        name: new.name,
        provider: anthropic_models::PROVIDER.parse().expect("it is not empty"),
        model_id: new.model_id,
        endpoint: ANTHROPIC_ENDPOINT.parse().expect("it is not empty"),
        credential_ref: credential.parse().expect("it is not empty"),
        input_microusd_per_million_tokens: new.input_microusd_per_million_tokens,
        output_microusd_per_million_tokens: new.output_microusd_per_million_tokens,
        context_limit_tokens: new.context_limit_tokens,
        features: vec![ModelFeature::StructuredOutput, ModelFeature::ToolUse],
        enabled: true,
        may_receive_log_content: false,
    };
    save_model(editor, &model).await
}

/// What a person allows a model to do.
#[derive(Deserialize)]
pub struct Permissions {
    enabled: bool,
    may_receive_log_content: bool,
}

pub async fn change_permissions(
    editor: &SettingEditor<'_>,
    name: &NonEmptyText,
    new: Permissions,
) -> Result<()> {
    let found = find_record(editor.kv, &kv_keys::model(name)).await?;
    let mut model: RegisteredModel =
        found.ok_or_else(|| InterfaceError::new(ErrorKind::NotFound, name.as_str()))?;
    model.enabled = new.enabled;
    model.may_receive_log_content = new.may_receive_log_content;
    save_model(editor, &model).await
}

#[derive(Deserialize)]
pub struct Assign {
    task: ModelTask,
    primary: NonEmptyText,
    fallback: Option<NonEmptyText>,
}

impl From<Assign> for NewAssignment {
    fn from(assign: Assign) -> Self {
        Self {
            task: assign.task,
            primary: assign.primary,
            fallback: assign.fallback,
        }
    }
}

#[derive(Default, Serialize)]
pub struct ModelUse {
    calls: u64,
    cost_microusd: u64,
}

/// By the name of the model.
pub fn use_of_models(costs: &[CostLogEntry]) -> BTreeMap<String, ModelUse> {
    let mut uses: BTreeMap<String, ModelUse> = BTreeMap::new();
    for cost in costs {
        if let Some(name) = &cost.model_name {
            let of_model = uses.entry(name.to_string()).or_default();
            of_model.calls += 1;
            of_model.cost_microusd += *cost.cost_microusd;
        }
    }
    uses
}
