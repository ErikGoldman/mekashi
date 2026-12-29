//! Asks Claude models over the API of Anthropic.

use std::time::Duration;

use anthropic::types::messages::{
    ContentBlock, JsonOutputFormat, Message, MessageCreateParams, MessageParam, OutputConfig,
    StopReason,
};
use anthropic::{CallError, Client, json_schema};
use async_trait::async_trait;
use model_gateway::{ModelProvider, ProviderAnswer, Question, Usage};
use serde_json::{Map, Value};
use siem_contracts::{RegisteredModel, is_this_machine, protected_address};

/// The name in [`RegisteredModel::provider`].
pub const PROVIDER: &str = "anthropic";

pub struct AnthropicModels {
    /// For the whole answer. A job may take 10 minutes at most.
    pub time_limit: Duration,
}

#[async_trait]
impl ModelProvider for AnthropicModels {
    async fn ask(
        &self,
        model: &RegisteredModel,
        credential: &str,
        question: &Question,
    ) -> ProviderAnswer {
        let client = match self.client(model, credential) {
            Ok(client) => client,
            Err(reason) => return ProviderAnswer::Down { reason },
        };
        match client.messages().create(request(model, question)).await {
            Ok(message) => read(&message),
            Err(error) => without_answer(&error),
        }
    }
}

impl AnthropicModels {
    fn client(&self, model: &RegisteredModel, credential: &str) -> Result<Client, String> {
        let address = protected_address(&model.endpoint).map_err(|error| error.to_string())?;
        let mut client = Client::builder()
            .api_key(credential)
            .base_url(model.endpoint.as_str())
            .timeout(self.time_limit)
            // Much shorter, because until then nothing was paid, and the fallback can start.
            .connect_timeout(self.time_limit / 10)
            // The gateway counts each attempt, and does not hear of one that the SDK repeats.
            .max_retries(0)
            // Following one would send logs and the credential to an address that nobody chose.
            .max_redirects(0);
        if is_this_machine(&address) {
            client = client.no_proxy();
        }
        client
            .build()
            .map_err(|error| format!("its settings are wrong: {error}"))
    }
}

/// Asks for no fallback after a refusal. The API would choose a model that nobody registered, and which may
/// not receive log content.
fn request(model: &RegisteredModel, question: &Question) -> MessageCreateParams {
    let schema = json_schema::transform(Value::Object(question.output_schema.clone()));
    MessageCreateParams::new(
        model.model_id.as_str(),
        [MessageParam::user(question.data.as_str())],
        i64::from(question.max_output_tokens),
    )
    .system(question.instructions.as_str())
    .output_config(OutputConfig::new().format(JsonOutputFormat::new(schema)))
}

fn read(message: &Message) -> ProviderAnswer {
    let usage = Usage {
        input_tokens: message.usage.input_tokens.unsigned_abs(),
        output_tokens: message.usage.output_tokens.unsigned_abs(),
    };
    let nothing = |reason: &str| ProviderAnswer::NoOutput {
        reason: reason.to_owned(),
        usage,
    };
    match message.stop_reason {
        Some(StopReason::EndTurn) => match output(message) {
            Some(output) => ProviderAnswer::Output { output, usage },
            None => nothing("the answer is not a JSON object"),
        },
        Some(StopReason::Refusal) => nothing("the model refused"),
        Some(StopReason::MaxTokens) => nothing("the answer was too long"),
        Some(StopReason::SchemaEnforcementFailed) => {
            nothing("the model found no answer that matches the schema")
        }
        _ => nothing("the model stopped for an unknown reason"),
    }
}

fn output(message: &Message) -> Option<Map<String, Value>> {
    let text = message.content.iter().rev().find_map(|block| match block {
        ContentBlock::Text(block) => Some(&block.text),
        _ => None,
    })?;
    serde_json::from_str(text).ok()
}

/// Says nothing of the text of the error, because that could repeat a log.
fn without_answer(error: &CallError) -> ProviderAnswer {
    let down = |reason: String| ProviderAnswer::Down { reason };
    let lost = |reason: &str| ProviderAnswer::Lost {
        reason: reason.to_owned(),
    };
    match error {
        CallError::Api(error) => down(format!("the provider answered {:?}", error.kind())),
        CallError::Request(_) => down("the question could not be sent".to_owned()),
        CallError::Connection(error) if error.is_connect() => {
            down("no connection to the provider".to_owned())
        }
        CallError::Timeout(error) if error.is_connect() => {
            down("no connection to the provider".to_owned())
        }
        CallError::Timeout(_) => lost("the provider did not answer in time"),
        CallError::Connection(_) => lost("the connection broke before the answer was complete"),
        _ => lost("the answer could not be read"),
    }
}
