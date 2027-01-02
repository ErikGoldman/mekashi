use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use serde_json::{Map, Value};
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
- event_time: a VRL timestamp, from the log if it has one. It must be close to .received_at. If the error says that a \
time is unlikely, look for the mistake in how the program reads it: the order of day and month, the time zone, seconds \
or milliseconds, or a year that the log leaves out.
- ocsf: an object that follows the Open Cybersecurity Schema Framework. category_uid, class_uid, activity_id, \
type_uid and severity_id are required if the old program sets them, and type_uid is class_uid * 100 + activity_id.
- unmapped: an object with everything that has no OCSF attribute. No information of the log may be lost.

The same log must always give the same events. If a log cannot be read for certain, the program must fail and not \
guess. The program must compile, so handle every error of a function that can fail.

Your proposal is checked before it is used. It must pass all tests of the older versions, and on recent logs it must \
do at least as well as the old program. Every word of a log must be in one of its events, except times and words that \
the program itself contains, such as names of fields. If a field says nothing, such as the length of a list, name it in \
a comment of the program with the reason. For each sample, say how many events your program gives, and name a few \
important fields with the values that you read in the log yourself. Paths look like event_time, \
ocsf.actor.user.name or unmapped.port. Values are text: strings as they are, everything else as JSON.

Another model reviews a proposal that passed. If it objects, either change the program or say in answer_to_reviewer why \
it is right as it is. Without an objection, leave that text empty.

Use give_up if the samples are damaged or are not logs of this source, or if they do not show what they mean. Use it \
also if the error is about a time and the program reads that time correctly, because the clock of the machine may be \
wrong or the logs may be old. Never make up another time. Then a person has to look at them.";

/// Most of it is room for the reasoning.
const MAX_OUTPUT_TOKENS: u64 = 16_000;
/// With a longer program, a question to the strongest models could go past its cost limit.
const MAX_PROGRAM_BYTES: usize = 50_000;
const MAX_PROBLEM_CHARACTERS: usize = 4_000;
const MAX_COST: Microusd = Microusd(1_000_000);

/// A proposal that failed a check, or that the reviewer objects to.
#[derive(Clone, Debug)]
pub(crate) struct Refusal {
    pub program: NonEmptyText,
    pub problem: String,
}

/// What both the author and the reviewer see.
pub(crate) struct Material<'a> {
    pub cause: &'a Cause,
    /// That of the active parser.
    pub program: &'a str,
}

impl Material<'_> {
    pub fn shown(&self) -> Vec<UntrustedContent> {
        let mut shown_first = vec![
            shown("the parser", self.program),
            shown("the error", &self.cause.error),
        ];
        let samples = self.cause.samples.iter().enumerate();
        shown_first
            .extend(samples.map(|(number, it)| shown(&format!("sample {number}"), &body(it))));
        shown_first
    }
}

/// The error says why a model cannot help.
pub(crate) fn question(
    unread: &UnreadLogs,
    material: &Material<'_>,
    refusal: Option<&Refusal>,
) -> Result<ModelRequest, String> {
    let Material { cause, program } = material;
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
    let mut untrusted = material.shown();
    if let Some(Refusal { program, problem }) = refusal {
        let problem: String = problem.chars().take(MAX_PROBLEM_CHARACTERS).collect();
        untrusted.push(shown("your last proposal, which was refused", program));
        untrusted.push(shown("why it was refused", &problem));
    }
    Ok(author_request(unread, untrusted))
}

/// Tells the gateway enough to decide whether some model may answer.
pub(crate) fn first_question(unread: &UnreadLogs) -> ModelRequest {
    author_request(unread, vec![shown("the parser", "")])
}

fn author_request(unread: &UnreadLogs, untrusted: Vec<UntrustedContent>) -> ModelRequest {
    let forbidden = forbidden_functions().join(", ");
    let instructions = format!("{TASK}\n\nThese functions do not exist here: {forbidden}.");
    let task = ModelTask::ParserRepair;
    request(unread, task, instructions, untrusted, schema())
}

pub(crate) fn request(
    unread: &UnreadLogs,
    purpose: ModelTask,
    instructions: String,
    untrusted: Vec<UntrustedContent>,
    output_schema: Map<String, Value>,
) -> ModelRequest {
    ModelRequest {
        context: SpendContext {
            request_id: Id::try_from(Uuid::new_v4().to_string()).expect("hex digits and hyphens"),
            trace_id: unread.trace_id.clone(),
            stage: Stage::ParserRepair,
            source_id: Some(unread.source_id.clone()),
        },
        purpose,
        input: ModelInput {
            instructions: instructions.parse().expect("it is not empty"),
            untrusted,
        },
        output_schema,
        max_output_tokens: MAX_OUTPUT_TOKENS.try_into().expect("it is within bounds"),
        max_cost_microusd: MAX_COST,
        web: None,
        not_by: None,
    }
}

fn body(sample: &ParserTest) -> String {
    let bytes = STANDARD.decode(&sample.base64).unwrap_or_default();
    let (content_type, received_at) = (sample.content_type.as_str(), sample.received_at.as_str());
    let body = String::from_utf8_lossy(&bytes);
    format!("content_type: {content_type}\nreceived_at: {received_at}\nbody:\n{body}")
}

pub(crate) fn shown(label: &str, content: &str) -> UntrustedContent {
    UntrustedContent {
        label: label.parse().expect("it is not empty"),
        content: content.to_owned(),
    }
}
