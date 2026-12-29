use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use siem_contracts::{
    Id, Microusd, ModelInput, ModelRequest, ModelTask, NonEmptyText, ParserTest, SpendContext,
    Stage, UntrustedContent,
};
use uuid::Uuid;

use super::proposal::schema;
use super::unread::{Cause, MAX_SAMPLE_BYTES, UnreadLogs};
use crate::runtime::forbidden_functions;

const TASK: &str = "\
You repair a parser for a security team. The parser turns the logs of one source into events, and it cannot read some \
of them. You see the parser, the error and samples of these logs. Write a new version of the whole program that reads \
the samples and everything that the old one could read. Change no more than you must.

A parser is a program in VRL, the Vector Remap Language. It reads .body (the log as it arrived), .content_type and \
.received_at (when it arrived, as text). Its last expression is an array with at least one event. Each event is an \
object with exactly these fields:
- event_time: a VRL timestamp, from the log if it has one.
- ocsf: an object that follows the Open Cybersecurity Schema Framework. category_uid, class_uid, activity_id, \
type_uid and severity_id are required if the old program sets them, and type_uid is class_uid * 100 + activity_id.
- unmapped: an object with everything that has no OCSF attribute. No information of the log may be lost.

The same log must always give the same events. If a log cannot be read for certain, the program must fail and not \
guess. The program must compile, so handle every error of a function that can fail.

Your proposal is checked before it is used. It must pass all tests of the older versions, and on recent logs it must \
do at least as well as the old program. For each sample, say how many events your program gives, and name a few \
important fields with the values that you read in the log yourself. Paths look like event_time, \
ocsf.actor.user.name or unmapped.port. Values are text: strings as they are, everything else as JSON.

Use give_up if the samples are damaged or are not logs of this source, or if they do not show what they mean. Then a \
person has to look at them.";

/// Most of it is room for the reasoning.
const MAX_OUTPUT_TOKENS: u64 = 16_000;
/// With a longer program, a question to the strongest models could go past its cost limit.
const MAX_PROGRAM_BYTES: usize = 50_000;
const MAX_PROBLEM_CHARACTERS: usize = 4_000;
const MAX_COST: Microusd = Microusd(1_000_000);

/// A proposal that was refused.
#[derive(Clone, Debug)]
pub(crate) struct Refusal {
    pub program: NonEmptyText,
    pub problem: String,
}

/// The error says why a model cannot help.
pub(crate) fn question(
    unread: &UnreadLogs,
    cause: &Cause,
    program: &str,
    refusal: Option<&Refusal>,
) -> Result<ModelRequest, String> {
    if cause.samples.is_empty() {
        return Err(format!(
            "every such log is larger than {MAX_SAMPLE_BYTES} bytes"
        ));
    }
    if program.len() > MAX_PROGRAM_BYTES {
        return Err(format!(
            "the parser is longer than {MAX_PROGRAM_BYTES} bytes"
        ));
    }
    let mut untrusted = vec![
        shown("the parser", program),
        shown("the error", &cause.error),
    ];
    let samples = cause.samples.iter().enumerate();
    untrusted.extend(samples.map(|(number, it)| shown(&format!("sample {number}"), &body(it))));
    if let Some(Refusal { program, problem }) = refusal {
        let problem: String = problem.chars().take(MAX_PROBLEM_CHARACTERS).collect();
        untrusted.push(shown("your last proposal, which was refused", program));
        untrusted.push(shown("why it was refused", &problem));
    }
    Ok(request(unread, untrusted))
}

/// Tells the gateway enough to decide whether some model may answer.
pub(crate) fn first_question(unread: &UnreadLogs) -> ModelRequest {
    request(unread, vec![shown("the parser", "")])
}

fn request(unread: &UnreadLogs, untrusted: Vec<UntrustedContent>) -> ModelRequest {
    let forbidden = forbidden_functions().join(", ");
    let instructions = format!("{TASK}\n\nThese functions do not exist here: {forbidden}.");
    ModelRequest {
        context: SpendContext {
            request_id: Id::try_from(Uuid::new_v4().to_string()).expect("hex digits and hyphens"),
            trace_id: unread.trace_id.clone(),
            stage: Stage::ParserRepair,
            source_id: Some(unread.source_id.clone()),
        },
        purpose: ModelTask::ParserRepair,
        input: ModelInput {
            instructions: instructions.parse().expect("it is not empty"),
            untrusted,
        },
        output_schema: schema(),
        max_output_tokens: MAX_OUTPUT_TOKENS.try_into().expect("it is within bounds"),
        max_cost_microusd: MAX_COST,
    }
}

fn body(sample: &ParserTest) -> String {
    let bytes = STANDARD.decode(&sample.base64).unwrap_or_default();
    let (content_type, received_at) = (sample.content_type.as_str(), sample.received_at.as_str());
    let body = String::from_utf8_lossy(&bytes);
    format!("content_type: {content_type}\nreceived_at: {received_at}\nbody:\n{body}")
}

fn shown(label: &str, content: &str) -> UntrustedContent {
    UntrustedContent {
        label: label.parse().expect("it is not empty"),
        content: content.to_owned(),
    }
}
