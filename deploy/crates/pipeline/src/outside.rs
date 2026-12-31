use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use anthropic_models::AnthropicModels;
use model_gateway::ModelProvider;

pub const STORAGE_TIME_LIMIT: Duration = Duration::from_secs(60);
pub const WEBHOOK_TIME_LIMIT: Duration = Duration::from_secs(5);
/// A model can think for a while before it answers.
const MODEL_TIME_LIMIT: Duration = Duration::from_secs(180);

/// Whoever runs AI models for every installation.
pub fn model_providers() -> BTreeMap<String, Arc<dyn ModelProvider>> {
    let anthropic = AnthropicModels {
        time_limit: MODEL_TIME_LIMIT,
    };
    BTreeMap::from([(
        anthropic_models::PROVIDER.to_owned(),
        Arc::new(anthropic) as Arc<dyn ModelProvider>,
    )])
}
