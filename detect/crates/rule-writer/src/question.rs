use detect::MAX_MATCHES_A_DAY;
use siem_contracts::{
    Id, Microusd, ModelInput, ModelRequest, ModelTask, SpendContext, Stage, TraceId,
    UntrustedContent,
};
use uuid::Uuid;

use crate::RuleWish;
use crate::proposal::schema;

const TASK: &str = "\
You write a detection rule for a security team. A person says what to look for in the logs of one source. Write one rule in \
the Sigma format that finds it, and example logs that show what it finds and what it leaves alone. The person is the only \
one who can save the rule, and may know little about Sigma.

How a rule works here:
- A parser turns each log into events. The rule looks at the fields of these events.
- The data has a file with names. Use one logsource of its `names` as it is. `only` says which events that one is for. \
`fields` say what Sigma calls a field and where it is in the event. If there are `named_values`, a rule reads the value \
called X of such a list as <list>.X, for example parameters.NEW_VALUE. If there is `words_in`, a list of words without a \
field looks there. If keeps_other_fields is true, every other field of the log that the event has under `unmapped` keeps \
its own name, such as requestParameters.bucketName. If it is false, no other field can be used. Those in `not_kept` never can.
- Understood are searches with lists and maps, the modifiers contains, startswith, endswith, all and exists, the wildcards \
* and ?, null, and conditions with and, or, not, brackets, `1 of` and `all of`. Upper and lower case are the same.
- To count events, put a document with a correlation of the type event_count before the rule, separated by ---. It needs \
rules (the name of the inner rule), group-by, timespan (at most 1d) and a condition with gte or gt. Windows do not overlap.
- Nothing else of Sigma is understood: no other modifiers such as re or cidr, no other correlations, no timeframe.
- Give it a title that says what happened, as a person would say it. Give it a short id of lower-case letters and hyphens, and \
a level: low for what is often normal and only counts together with other signals, medium for what somebody should see \
with other evidence, high if a person should look at it soon, and critical only if it is almost certainly an attack.

What makes a good rule:
- It finds what the person means, and not only the words. Think of other ways to do the same thing in this source.
- It says whether the action has to succeed. An attempt that was refused is something else.
- It does not match normal work. In the last 24 hours it may give no more than MAX_MATCHES signals.
- It leaves out nobody by name, address or machine, unless the person asks for that. Logs can be written by an attacker who wants to \
be left out. If something in them looks normal and would make noise, say so in `misses` and let the person decide.

The examples are run through the real parser and the real detector:
- At least one gives a signal, and at least one does not although it is close, such as the same action refused, or one \
event fewer than the rule counts.
- Each log is complete, as the source itself would send it, with a time. `times` says how often it arrives, 1 if the rule does not \
count. Make up names, take addresses from 192.0.2.0/24, 198.51.100.0/24 or 203.0.113.0/24, and copy nothing secret from the events.

In `explanation`, tell the person in two or three plain sentences what the rule finds, and when it gives a signal although \
nothing is wrong. In `misses`, say what it cannot see. Say there too if you are not sure that a name of a field, an \
action or a value is right, because you did not see it in the data.

If a check fails, you get your last rule and the problem. Repair the rule if it is wrong, and an example only if the example is \
wrong. Use give_up if these logs cannot show what the person wants, or if the wish is not about finding something in \
them, and say why in words for that person.";

/// Most of it is room for the reasoning.
const MAX_OUTPUT_TOKENS: u64 = 16_000;
const MAX_COST: Microusd = Microusd(1_000_000);
const MAX_PROBLEM_CHARACTERS: usize = 6_000;

/// What the model learns about the source.
pub(crate) struct Material {
    pub names: &'static str,
    pub parser: String,
    /// Events of the last 24 hours.
    pub samples: Vec<String>,
}

/// A rule that failed a check.
pub(crate) struct Refusal {
    pub sigma: String,
    pub problem: String,
}

/// The wish stands beside the task, because it is the only part that comes from a person of the team.
pub(crate) fn question(
    wish: &RuleWish,
    material: &Material,
    refusal: Option<&Refusal>,
) -> ModelRequest {
    let task = TASK.replace("MAX_MATCHES", &MAX_MATCHES_A_DAY.to_string());
    let instructions = format!("{task}\n\nThe person wants this:\n{}", wish.wish.as_str());
    let instructions = match &wish.change {
        Some(_) => format!("{instructions}\n\nChange the existing rule for that, and keep its id."),
        None => instructions,
    };
    let mut untrusted = vec![
        shown("the names for Sigma", material.names),
        shown("the parser", &material.parser),
    ];
    let samples = material.samples.iter().enumerate();
    untrusted.extend(samples.map(|(number, it)| shown(&format!("recent event {number}"), it)));
    untrusted.extend(wish.change.iter().map(|it| shown("the existing rule", it)));
    if let Some(Refusal { sigma, problem }) = refusal {
        let problem: String = problem.chars().take(MAX_PROBLEM_CHARACTERS).collect();
        untrusted.push(shown("your last rule, which failed", sigma));
        untrusted.push(shown("the problem", &problem));
    }
    ModelRequest {
        context: SpendContext {
            request_id: Id::try_from(Uuid::new_v4().to_string()).expect("hex digits and hyphens"),
            trace_id: TraceId::try_from(Uuid::new_v4().simple().to_string()).expect("hex digits"),
            stage: Stage::Detect,
            source_id: Some(wish.source_id.clone()),
        },
        purpose: ModelTask::RuleWriting,
        input: ModelInput {
            instructions: instructions.parse().expect("it is not empty"),
            untrusted,
        },
        output_schema: schema(),
        max_output_tokens: MAX_OUTPUT_TOKENS.try_into().expect("it is within bounds"),
        max_cost_microusd: MAX_COST,
        web: None,
        not_by: None,
    }
}

fn shown(label: &str, content: &str) -> UntrustedContent {
    UntrustedContent {
        label: label.parse().expect("it is not empty"),
        content: content.to_owned(),
    }
}
