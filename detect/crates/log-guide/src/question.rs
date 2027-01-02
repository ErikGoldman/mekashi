use siem_contracts::{
    Id, Microusd, ModelInput, ModelRequest, ModelTask, SpendContext, Stage, TraceId,
    UntrustedContent, WebReading,
};
use uuid::Uuid;

use crate::ExampleWish;

const TASK: &str = "\
You find out what a log looks like, for a person who writes a detection rule. Such a log may never have arrived here. The \
person needs a real one: a rule that is tested with an invented log never fires, and nobody notices.

Search the web and open the pages that show such a log or say what its fields and values are. Prefer the documentation of \
whoever makes the program that writes these logs. Open a page before you name it, because a search result is not enough.

Then write one log:
- It is complete and has exactly the form of the sample, which our parser can read. Keep all outer parts of it.
- Take the names of fields, the name of the action, error codes and fixed texts from the pages, letter by letter. If no \
page has one of them, leave it out if the log is still complete without it, and say so in `doubts`.
- Make up only what belongs to one event, such as names of people and the time. Take addresses from 192.0.2.0/24, 198.51.100.0/24 \
or 203.0.113.0/24.

`telling_values` are the one to three texts in the log that say what happened, such as the name of the action and an error code. \
Write them exactly as they are in the log. They are not names of fields.
`references` are the pages that you opened and used. `quote` is a passage of the page, copied letter by letter, with at least one \
of the telling values in it. It has at most 300 characters. A program looks for the quote on the page, so a quote from memory \
counts as a guess.
`doubts` says in plain words what you did not find on any page and filled in yourself. Leave it empty only if there is nothing.

If you find no page, still write the log as you know it, with no references, and say in `doubts` that it is from memory. Use \
give_up only if this type of log never has what the person asks for, and say why. If a check fails, you get your last log and \
the problem.";

/// Most of it is room for the reasoning.
const MAX_OUTPUT_TOKENS: u64 = 16_000;
/// Most questions cost a tenth of this. It is for a model that reads everything it may, again and again.
const MAX_COST: Microusd = Microusd(5_000_000);
const MAX_SEARCHES: u64 = 3;
const MAX_PAGES: u64 = 4;
/// About 60 KB. Long lists of actions are cut off.
const MAX_TOKENS_OF_A_PAGE: u64 = 15_000;

pub(crate) struct Material {
    pub title: String,
    pub official_sites: &'static [String],
    pub parser: String,
    pub sample: Option<String>,
}

/// A log that failed a check.
pub(crate) struct Refusal {
    pub log: String,
    pub problem: String,
}

/// Holds no log that arrived here, because the model writes what it searches for, and that leaves the system.
pub(crate) fn question(
    wish: &ExampleWish,
    material: &Material,
    refusal: Option<&Refusal>,
) -> ModelRequest {
    let Material {
        title,
        official_sites,
        ..
    } = material;
    let sites = match official_sites {
        [] => String::new(),
        sites => format!(" Official pages are at {}.", sites.join(", ")),
    };
    let wish_text = wish.wish.as_str();
    let instructions = format!(
        "{TASK}\n\nThe type of log is {title}.{sites}\n\nThe person wants this:\n{wish_text}"
    );
    let mut untrusted = vec![shown("the parser", &material.parser)];
    untrusted.extend(
        material
            .sample
            .iter()
            .map(|it| shown("a log of this type", it)),
    );
    if let Some(Refusal { log, problem }) = refusal {
        untrusted.push(shown("your last log, which failed", log));
        untrusted.push(shown("the problem", problem));
    }
    ModelRequest {
        context: SpendContext {
            request_id: Id::try_from(Uuid::new_v4().to_string()).expect("hex digits and hyphens"),
            trace_id: TraceId::try_from(Uuid::new_v4().simple().to_string()).expect("hex digits"),
            stage: Stage::Detect,
            source_id: Some(wish.source_id.clone()),
        },
        purpose: ModelTask::LogExamples,
        input: ModelInput {
            instructions: instructions.parse().expect("it is not empty"),
            untrusted,
        },
        output_schema: crate::proposal::schema(),
        max_output_tokens: MAX_OUTPUT_TOKENS.try_into().expect("it is within bounds"),
        max_cost_microusd: MAX_COST,
        web: Some(WebReading {
            max_searches: MAX_SEARCHES.try_into().expect("it is within bounds"),
            max_pages: MAX_PAGES.try_into().expect("it is within bounds"),
            max_tokens_of_a_page: MAX_TOKENS_OF_A_PAGE
                .try_into()
                .expect("it is within bounds"),
        }),
        not_by: None,
    }
}

fn shown(label: &str, content: &str) -> UntrustedContent {
    UntrustedContent {
        label: label.parse().expect("it is not empty"),
        content: content.to_owned(),
    }
}
