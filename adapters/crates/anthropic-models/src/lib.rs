//! Asks Claude models over the API of Anthropic.

use std::time::Duration;

use anthropic::types::messages::{
    AllowedCaller, ContentBlock, DocumentBlockSource, JsonOutputFormat, Message,
    MessageCreateParams, MessageParam, OutputConfig, StopReason, ToolUnion, WebFetchTool20260318,
    WebFetchToolResultBlockContent, WebSearchTool20260318,
};
use anthropic::{CallError, Client, json_schema};
use async_trait::async_trait;
use model_gateway::{ModelProvider, ProviderAnswer, Question, Usage};
use serde_json::{Map, Value};
use siem_contracts::{RegisteredModel, WebPage, WebReading, is_this_machine, protected_address};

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
    let request = MessageCreateParams::new(
        model.model_id.as_str(),
        [MessageParam::user(question.data.as_str())],
        i64::from(question.max_output_tokens),
    )
    .system(question.instructions.as_str())
    .output_config(OutputConfig::new().format(JsonOutputFormat::new(schema)));
    match &question.web {
        Some(web) => request.tools(web_tools(web)),
        None => request,
    }
}

/// The model calls them itself. Otherwise it would write code that filters the pages, and the answer would not hold all that
/// it read.
fn web_tools(web: &WebReading) -> Vec<ToolUnion> {
    let limit = |count: u64| i64::try_from(count).expect("the schema limits it");
    let directly = || vec![AllowedCaller::Direct];
    vec![
        ToolUnion::WebSearch20260318(
            WebSearchTool20260318::new()
                .allowed_callers(directly())
                .max_uses(limit(web.max_searches.into())),
        ),
        ToolUnion::WebFetch20260318(
            WebFetchTool20260318::new()
                .allowed_callers(directly())
                .max_uses(limit(web.max_pages.into()))
                .max_content_tokens(limit(web.max_tokens_of_a_page.into())),
        ),
    ]
}

fn read(message: &Message) -> ProviderAnswer {
    let usage = usage(message);
    let nothing = |reason: &str| ProviderAnswer::NoOutput {
        reason: reason.to_owned(),
        usage,
    };
    match message.stop_reason {
        Some(StopReason::EndTurn) => match output(message) {
            Some(output) => ProviderAnswer::Output {
                output,
                pages: pages(message),
                usage,
            },
            None => nothing("the answer is not a JSON object"),
        },
        // It does that after more steps than a question may have.
        Some(StopReason::PauseTurn) => nothing("the model read the web for too long"),
        Some(StopReason::Refusal) => nothing("the model refused"),
        Some(StopReason::MaxTokens) => nothing("the answer was too long"),
        Some(StopReason::SchemaEnforcementFailed) => {
            nothing("the model found no answer that matches the schema")
        }
        _ => nothing("the model stopped for an unknown reason"),
    }
}

fn usage(message: &Message) -> Usage {
    let count = |tokens: Option<i64>| tokens.unwrap_or_default().unsigned_abs();
    let usage = &message.usage;
    let searches = usage.server_tool_use.as_ref();
    Usage {
        // To read from the cache is cheaper and to write to it a little dearer. Only reading the web uses it.
        input_tokens: usage.input_tokens.unsigned_abs()
            + count(usage.cache_read_input_tokens)
            + count(usage.cache_creation_input_tokens)
                .saturating_mul(5)
                .div_ceil(4),
        output_tokens: usage.output_tokens.unsigned_abs(),
        searches: searches.map_or(0, |it| it.web_search_requests.unsigned_abs()),
    }
}

/// What the provider says that it opened. The model cannot change that.
fn pages(message: &Message) -> Vec<WebPage> {
    let pages = message.content.iter().filter_map(|block| {
        let ContentBlock::WebFetchToolResult(result) = block else {
            return None;
        };
        let WebFetchToolResultBlockContent::Result(page) = &result.content else {
            return None;
        };
        Some(WebPage {
            url: page.url.parse().ok()?,
            title: page.content.title.clone().unwrap_or_default(),
            text: match &page.content.source {
                DocumentBlockSource::Text(text) => text.data.clone(),
                _ => String::new(),
            },
        })
    });
    pages.collect()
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
