use std::process::Stdio;
use std::time::Duration;

use async_trait::async_trait;
use model_gateway::{ModelProvider, ProviderAnswer, Question, Usage};
use serde::Deserialize;
use serde_json::{Map, Value};
use siem_contracts::RegisteredModel;
use tempfile::TempDir;
use tokio::io::AsyncWriteExt;
use tokio::process::Command;
use tokio::time::timeout;

const LONGEST_ANSWER: Duration = Duration::from_mins(15);

/// Asks through the `claude` program of the person who runs an evaluation, so that their subscription pays and not an API
/// key. Only for evaluations. It gets no tools, and it starts in an empty folder, so that it reads no files of ours.
pub struct ClaudeCode;

/// The part of its answer that matters here.
#[derive(Deserialize)]
struct Printed {
    is_error: bool,
    result: Option<String>,
    structured_output: Option<Map<String, Value>>,
    usage: PrintedUsage,
}

#[derive(Deserialize)]
struct PrintedUsage {
    input_tokens: u64,
    cache_creation_input_tokens: u64,
    cache_read_input_tokens: u64,
    output_tokens: u64,
}

#[async_trait]
impl ModelProvider for ClaudeCode {
    async fn ask(&self, model: &RegisteredModel, _: &str, question: &Question) -> ProviderAnswer {
        let printed = match timeout(LONGEST_ANSWER, run(&model.model_id, question)).await {
            Ok(Ok(printed)) => printed,
            Ok(Err(reason)) => return ProviderAnswer::Down { reason },
            Err(_) => {
                let reason = "claude did not answer in time".to_owned();
                return ProviderAnswer::Lost { reason };
            }
        };
        read(&printed)
    }
}

async fn run(model: &str, question: &Question) -> Result<Vec<u8>, String> {
    let describe = |error: std::io::Error| format!("claude: {error}");
    let folder = TempDir::new().map_err(describe)?;
    let schema = Value::Object(question.output_schema.clone()).to_string();
    let mut claude = Command::new("claude")
        .args(["--print", "--output-format", "json"])
        .args(["--no-session-persistence", "--strict-mcp-config"])
        .args(["--tools", "", "--setting-sources", ""])
        .args(["--model", model, "--json-schema", &schema])
        .args(["--system-prompt", &question.instructions])
        .env(
            "CLAUDE_CODE_MAX_OUTPUT_TOKENS",
            question.max_output_tokens.to_string(),
        )
        // With one of these, it would use the API, and not the subscription.
        .env_remove("ANTHROPIC_API_KEY")
        .env_remove("ANTHROPIC_AUTH_TOKEN")
        .current_dir(folder.path())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .kill_on_drop(true)
        .spawn()
        .map_err(describe)?;
    let mut input = claude.stdin.take().expect("it is piped");
    let data = question.data.as_bytes();
    input.write_all(data).await.map_err(describe)?;
    drop(input);
    let output = claude.wait_with_output().await.map_err(describe)?;
    Ok(output.stdout)
}

fn read(printed: &[u8]) -> ProviderAnswer {
    let Ok(printed) = serde_json::from_slice::<Printed>(printed) else {
        let reason = "nobody can read what claude printed".to_owned();
        return ProviderAnswer::Down { reason };
    };
    let said = printed.result.unwrap_or_default();
    if printed.is_error {
        return ProviderAnswer::Down { reason: said };
    }
    let used = printed.usage;
    let usage = Usage {
        input_tokens: used.input_tokens
            + used.cache_creation_input_tokens
            + used.cache_read_input_tokens,
        output_tokens: used.output_tokens,
        searches: 0,
    };
    match printed.structured_output {
        Some(output) => ProviderAnswer::Output {
            output,
            pages: Vec::new(),
            usage,
        },
        None => ProviderAnswer::NoOutput {
            reason: said,
            usage,
        },
    }
}

#[cfg(test)]
mod tests {
    use model_gateway::ProviderAnswer;
    use serde_json::json;

    use super::read;

    fn printed(is_error: bool, output: &serde_json::Value) -> Vec<u8> {
        let usage = json!({
            "input_tokens": 1, "cache_creation_input_tokens": 20, "cache_read_input_tokens": 300,
            "output_tokens": 4000,
        });
        let printed = json!({
            "is_error": is_error, "result": "text", "structured_output": output, "usage": usage,
        });
        printed.to_string().into_bytes()
    }

    #[test]
    fn what_claude_prints_becomes_an_answer() {
        let ProviderAnswer::Output { output, usage, .. } =
            read(&printed(false, &json!({ "n": 7 })))
        else {
            panic!("it has an output");
        };
        assert_eq!(output["n"], 7);
        assert_eq!((usage.input_tokens, usage.output_tokens), (321, 4000));

        let without = read(&printed(false, &json!(null)));
        assert!(matches!(without, ProviderAnswer::NoOutput { .. }));
        for failed in [printed(true, &json!(null)), b"Please log in".to_vec()] {
            assert!(matches!(read(&failed), ProviderAnswer::Down { .. }));
        }
    }
}
