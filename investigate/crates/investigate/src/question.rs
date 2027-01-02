use serde_json::{Value, json};
use siem_contracts::query::quoted;
use siem_contracts::{
    CaseRequest, Id, Microusd, ModelInput, ModelRequest, ModelTask, NonEmptyText, SpendContext,
    Stage, Timestamp, TraceId, UntrustedContent,
};
use uuid::Uuid;

use crate::next_step::{WantedQuery, schema};
use crate::results::QueryResult;
use crate::tables::TABLES;

const TASK: &str = "\
You investigate a case for a security team. Detection rules found signals in logs, and signals that share an entity \
became this case. Find out what happened, and whether it is an attack, a mistake or normal work.

Each of your answers is one step:
- query: read the tables with one SELECT statement in DuckDB's dialect. Say what you want to learn from it. You see \
its result before your next step. Always limit the rows. events_current has only the events of the period, from its \
start up to its end, both like 2026-01-15T10:00:00Z. Keep it as short as you can, because a long one is slow. If you \
look for one thing, such as an email address, an IP address, a hostname or a file hash, write it as value. Then \
events_current has only the events with it, and that is much faster than a condition in SQL. Otherwise value is null.
- go_deeper: let a stronger model continue. Do this if the case is hard to understand.
- report: end the investigation.

In the report, root_cause says in one or two sentences what caused the signals. Use null if the results do not show \
it. The evidence has everything else that a person should know, one claim each. Every claim, the root cause too, \
lists the numbers of the results that show it. Claim only what a result shows, because a report with a claim that no \
result supports is refused. next_step proposes what a person should do now. Nobody does it without a person.

You have few steps, so report as soon as the results are enough. If a result shows that the logs do not say, report \
that.";

const ABOUT_COLUMNS: &str = "\
All times are TIMESTAMPTZ in UTC. ocsf and unmapped are JSON as text, so read them with json_extract_string(ocsf, \
'$.actor.user.name'). ocsf follows the Open Cybersecurity Schema Framework, and unmapped has the fields of the log \
that it has no place for. entities is a list of {type, value}. To find the events of an entity, use \
list_contains(list_transform(entities, lambda e: e.value), 'alice'). indexed_values has in the same form what value \
can find. The event_ids of a signal name its events.";

/// Most of it is room for the reasoning.
const MAX_OUTPUT_TOKENS: u64 = 8_000;
/// Of all results together. With this, a question to the strongest models stays below its cost limit.
const BYTES_OF_RESULTS: usize = 80_000;
const MAX_QUERY_SHOWN: usize = 4_000;

/// What happened in an investigation so far.
#[derive(Clone, Debug)]
pub(crate) enum Event {
    /// The numbers are those by which a report names a result.
    Found {
        number: usize,
        result: QueryResult,
    },
    NotFound {
        sql: NonEmptyText,
        reason: String,
    },
    /// What a model said to the stronger one.
    WentDeeper {
        reason: String,
    },
}

/// What a model did wrong in its last answer.
#[derive(Clone, Copy, Debug)]
pub(crate) enum Correction {
    NoSupport,
    Unreadable,
}

pub(crate) struct Progress<'a> {
    pub case: &'a CaseRequest,
    pub now: &'a Timestamp,
    pub events: &'a [Event],
    pub correction: Option<Correction>,
    pub is_last: bool,
    /// Whether the model may ask for a stronger one.
    pub can_go_deeper: bool,
}

pub(crate) fn question(
    progress: &Progress<'_>,
    purpose: ModelTask,
    max_cost_microusd: Microusd,
) -> ModelRequest {
    let mut untrusted = vec![untrusted_text("case", about(progress.case).to_string())];
    untrusted.extend(shown(progress.events));
    ModelRequest {
        context: context(&progress.case.trace_id),
        purpose,
        input: ModelInput {
            instructions: instructions(progress).parse().expect("it is not empty"),
            untrusted,
        },
        output_schema: schema(progress.can_go_deeper, progress.is_last),
        max_output_tokens: MAX_OUTPUT_TOKENS.try_into().expect("it is not zero"),
        max_cost_microusd,
        web: None,
        not_by: None,
    }
}

/// The smallest question of an investigation, to find out whether a model is there.
pub(crate) fn first_question(case: &CaseRequest) -> ModelRequest {
    let progress = Progress {
        case,
        now: &Timestamp::from_unix_ms(0).expect("1970 exists"),
        events: &[],
        correction: None,
        is_last: false,
        can_go_deeper: true,
    };
    question(&progress, ModelTask::InvestigateSimple, Microusd(1_000_000))
}

/// Every investigation starts with the signals of its case.
pub(crate) fn first_query(case: &CaseRequest) -> WantedQuery {
    let ids: Vec<String> = case.signal_ids.iter().map(|id| quoted(id)).collect();
    let sql = format!(
        "SELECT signal_id, rule_id, severity, source_id, event_time, entities, len(event_ids) AS event_count, \
         event_ids[1:5] AS first_event_ids FROM signals WHERE signal_id IN ({}) ORDER BY event_time, signal_id",
        ids.join(", ")
    );
    WantedQuery {
        purpose: "See the signals of the case".to_owned(),
        sql: sql.parse().expect("it is not empty"),
        // It reads no events.
        value: None,
        period: None,
    }
}

pub(crate) fn context(trace_id: &TraceId) -> SpendContext {
    SpendContext {
        request_id: Id::try_from(Uuid::new_v4().to_string()).expect("hex digits and hyphens"),
        trace_id: trace_id.clone(),
        stage: Stage::Investigate,
        source_id: None,
    }
}

fn instructions(progress: &Progress<'_>) -> String {
    let now = progress.now.as_str();
    let mut parts = vec![
        TASK.to_owned(),
        format!("The tables and their columns are:\n{TABLES}\n\n{ABOUT_COLUMNS}"),
        format!("It is now {now}."),
    ];
    match progress.correction {
        Some(Correction::NoSupport) => parts.push(
            "Your last report was refused. Each claim must list at least one result, and only numbers of results \
             that you see here."
                .to_owned(),
        ),
        Some(Correction::Unreadable) => {
            parts.push("Your last answer could not be read, so give a new one.".to_owned());
        }
        None => {}
    }
    if progress.is_last {
        parts.push("This is your last step, so give your report now.".to_owned());
    }
    parts.join("\n\n")
}

fn about(case: &CaseRequest) -> Value {
    json!({
        "case_id": case.case_id,
        "score": case.score,
        "entities": case.entities,
        "newest_reason": case.reason,
    })
}

/// If there is too much, the oldest results are left out, but not that they were there.
fn shown(events: &[Event]) -> Vec<UntrustedContent> {
    let mut room = BYTES_OF_RESULTS;
    let mut newest_first = Vec::new();
    for event in events.iter().rev() {
        let (label, content) = match event {
            Event::Found { number, result } => {
                let mut rows = result.shown();
                if rows.len() > room {
                    rows =
                        "The rows are left out here. Run the query again to see them.".to_owned();
                }
                room = room.saturating_sub(rows.len());
                let (purpose, sql) = (cut(&result.purpose), cut(&result.sql));
                let content = format!("purpose: {purpose}\nquery: {sql}\n{rows}");
                (format!("result {number}"), content)
            }
            Event::NotFound { sql, reason } => {
                let content = format!("query: {}\nerror: {}", cut(sql), cut(reason));
                ("query without a result".to_owned(), content)
            }
            Event::WentDeeper { reason } => ("why a stronger model".to_owned(), cut(reason)),
        };
        newest_first.push(untrusted_text(&label, content));
    }
    newest_first.reverse();
    newest_first
}

fn cut(text: &str) -> String {
    text.chars().take(MAX_QUERY_SHOWN).collect()
}

fn untrusted_text(label: &str, content: String) -> UntrustedContent {
    UntrustedContent {
        label: label.parse().expect("it is not empty"),
        content,
    }
}
