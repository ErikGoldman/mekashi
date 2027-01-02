use std::sync::{Arc, Mutex};
use std::time::Duration;

use anthropic_models::AnthropicModels;
use axum::http::{HeaderMap, StatusCode, header};
use axum::routing::post;
use axum::{Json, Router};
use model_gateway::{ModelProvider, ProviderAnswer, Question};
use serde_json::{Value, json};
use siem_contracts::{RegisteredModel, WebReading};
use tokio::net::TcpListener;

type Received = Arc<Mutex<Vec<(HeaderMap, Value)>>>;

/// Answers every question in the same way, and keeps what it got.
async fn api(status: u16, body: Value) -> (String, Received) {
    let received = Received::default();
    let kept = received.clone();
    let answer = async move |headers: HeaderMap, question: Json<Value>| {
        kept.lock().unwrap().push((headers, question.0));
        let location = [(header::LOCATION, "/v1/elsewhere")];
        (StatusCode::from_u16(status).unwrap(), location, Json(body))
    };
    serve(Router::new().route("/v1/messages", post(answer)), received).await
}

async fn serve(router: Router, received: Received) -> (String, Received) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, router).await });
    (address, received)
}

fn message(stop_reason: &str, text: &str) -> Value {
    json!({
        "id": "msg_1", "type": "message", "role": "assistant", "model": "claude-opus-5-6",
        "content": [
            { "type": "thinking", "thinking": "", "signature": "x" },
            { "type": "text", "text": text },
        ],
        "stop_reason": stop_reason, "stop_sequence": null,
        "usage": { "input_tokens": 120, "output_tokens": 45 },
    })
}

async fn ask(endpoint: &str) -> ProviderAnswer {
    ask_with(endpoint, None).await
}

async fn ask_with(endpoint: &str, web: Option<WebReading>) -> ProviderAnswer {
    let model = json!({
        "schema_version": 1, "name": "large", "provider": "anthropic", "model_id": "claude-opus-5-6",
        "endpoint": endpoint, "credential_ref": "models/anthropic",
        "input_microusd_per_million_tokens": 4_000_000,
        "output_microusd_per_million_tokens": 20_000_000,
        "context_limit_tokens": 1_000_000, "features": ["structured_output"],
        "enabled": true, "may_receive_log_content": true,
    });
    let model: RegisteredModel = serde_json::from_value(model).unwrap();
    let schema = json!({
        "type": "object", "required": ["score"],
        "properties": { "score": { "type": "integer", "minimum": 0, "maximum": 100 } },
    });
    let question = Question {
        instructions: "Review the group.".to_owned(),
        data: "[]".to_owned(),
        output_schema: serde_json::from_value(schema).unwrap(),
        max_output_tokens: 1_000,
        web,
    };
    let models = AnthropicModels {
        time_limit: Duration::from_millis(500),
    };
    models.ask(&model, "the-key", &question).await
}

#[tokio::test]
async fn the_question_arrives_as_the_api_wants_it() {
    let (address, received) = api(200, message("end_turn", r#"{"score": 7}"#)).await;
    let ProviderAnswer::Output { output, usage, .. } = ask(&address).await else {
        panic!("no output");
    };
    assert_eq!(Value::Object(output), json!({ "score": 7 }));
    assert_eq!((usage.input_tokens, usage.output_tokens), (120, 45));

    let received = received.lock().unwrap();
    let (headers, sent) = &received[0];
    let holds_the_key =
        |value: &axum::http::HeaderValue| value.to_str().unwrap().contains("the-key");
    assert!(headers.values().any(holds_the_key));
    assert_eq!(sent["model"], "claude-opus-5-6");
    assert_eq!(sent["max_tokens"], 1_000);
    assert_eq!(sent["system"], "Review the group.");
    assert_eq!(sent.get("tools"), None);
    assert_eq!(
        sent["messages"],
        json!([{ "role": "user", "content": "[]" }])
    );
    let schema = &sent["output_config"]["format"]["schema"];
    assert_eq!(schema["additionalProperties"], false);
    assert_eq!(
        schema["properties"]["score"].get("maximum"),
        None,
        "the API refuses it"
    );
    assert_eq!(
        sent.get("fallbacks"),
        None,
        "nobody registered another model"
    );
}

#[tokio::test]
async fn an_answer_without_a_usable_output_was_still_paid() {
    for (stop_reason, text) in [
        ("refusal", ""),
        ("max_tokens", r#"{"score": 7}"#),
        ("schema_enforcement_failed", r#"{"score": 7}"#),
        ("pause_turn", r#"{"score": 7}"#),
        ("something_new", r#"{"score": 7}"#),
        ("end_turn", "Here is the score: 7"),
        ("end_turn", "7"),
    ] {
        let (address, _) = api(200, message(stop_reason, text)).await;
        let answer = ask(&address).await;
        let ProviderAnswer::NoOutput { usage, .. } = answer else {
            panic!("{stop_reason}: {answer:?}");
        };
        assert_eq!(usage.output_tokens, 45);
    }
}

#[tokio::test]
async fn an_error_costs_nothing_and_is_not_repeated_in_secret() {
    for status in [302, 400, 401, 404, 429, 500, 529] {
        let error = json!({
            "type": "error", "error": { "type": "some_error", "message": "a line of a log" },
        });
        let (address, received) = api(status, error).await;
        let answer = ask(&address).await;
        let ProviderAnswer::Down { reason } = answer else {
            panic!("{status}: {answer:?}");
        };
        assert!(!reason.contains("a line of a log"), "{reason}");
        assert_eq!(received.lock().unwrap().len(), 1, "{status}");
    }
}

#[tokio::test]
async fn without_a_server_nothing_was_paid() {
    let answer = ask("http://127.0.0.1:1").await;
    assert!(matches!(answer, ProviderAnswer::Down { .. }), "{answer:?}");
}

#[tokio::test]
async fn an_answer_that_does_not_arrive_may_have_been_paid() {
    let slow = async || tokio::time::sleep(Duration::from_secs(60)).await;
    let router = Router::new().route("/v1/messages", post(slow));
    let (address, _) = serve(router, Received::default()).await;
    let answer = ask(&address).await;
    assert!(matches!(answer, ProviderAnswer::Lost { .. }), "{answer:?}");

    let (address, _) = api(200, json!("not a message")).await;
    let answer = ask(&address).await;
    assert!(matches!(answer, ProviderAnswer::Lost { .. }), "{answer:?}");
}

/// Later checks compare what the model says with the text of the pages, so that text must come from the provider.
#[tokio::test]
async fn the_pages_that_the_model_opened_come_with_the_answer() {
    let web = json!({ "max_searches": 2, "max_pages": 3, "max_tokens_of_a_page": 4_000 });
    let direct = json!({ "type": "direct" });
    let mut answer = message("end_turn", r#"{"score": 7}"#);
    let content = answer["content"].as_array_mut().unwrap();
    let page = |source: Value| {
        json!({
            "type": "web_fetch_tool_result", "tool_use_id": "s", "caller": direct,
            "content": {
                "type": "web_fetch_result", "url": "https://example.com/a", "retrieved_at": null,
                "content": { "type": "document", "title": "A", "citations": null, "source": source },
            },
        })
    };
    let before = [
        json!({ "type": "text", "text": "I look for it." }),
        json!({ "type": "web_search_tool_result", "tool_use_id": "s", "caller": direct, "content": [
            { "type": "web_search_result", "url": "https://example.com/b", "title": "B", "encrypted_content": "x",
              "page_age": null },
        ] }),
        page(json!({ "type": "text", "media_type": "text/plain", "data": "The text" })),
        page(json!({ "type": "base64", "media_type": "application/pdf", "data": "JVBE" })),
        json!({ "type": "web_fetch_tool_result", "tool_use_id": "s", "caller": direct, "content": {
            "type": "web_fetch_tool_result_error", "error_code": "url_not_accessible",
        } }),
    ];
    content.splice(0..0, before);
    answer["usage"]["server_tool_use"] =
        json!({ "web_search_requests": 1, "web_fetch_requests": 3 });
    answer["usage"]["cache_read_input_tokens"] = json!(1_000);
    answer["usage"]["cache_creation_input_tokens"] = json!(100);
    let (address, received) = api(200, answer).await;
    let web = serde_json::from_value(web).unwrap();
    let ProviderAnswer::Output {
        output,
        pages,
        usage,
    } = ask_with(&address, Some(web)).await
    else {
        panic!("no output");
    };
    assert_eq!(Value::Object(output), json!({ "score": 7 }));
    let pages: Vec<_> = pages
        .iter()
        .map(|it| (it.url.as_str(), &*it.text))
        .collect();
    assert_eq!(
        pages,
        [
            ("https://example.com/a", "The text"),
            ("https://example.com/a", "")
        ]
    );
    assert_eq!((usage.input_tokens, usage.searches), (120 + 1_000 + 125, 1));

    let tools = &received.lock().unwrap()[0].1["tools"];
    assert_eq!(
        *tools,
        json!([
            { "type": "web_search_20260318", "name": "web_search", "allowed_callers": ["direct"], "max_uses": 2 },
            { "type": "web_fetch_20260318", "name": "web_fetch", "allowed_callers": ["direct"], "max_uses": 3,
              "max_content_tokens": 4_000 },
        ])
    );
}
