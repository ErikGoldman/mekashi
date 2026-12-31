//! What a model in the lab proposes for a broken parser, and what must be known about every source in the end.

use std::collections::BTreeMap;

use model_gateway::Question;
use parsers::{STARTER_PARSERS, UnreadLogs, parser_tests, unread_logs_of};
use serde_json::{Value, json};
use siem_contracts::decisions::{RecordState, SourceCondition};
use siem_contracts::identity::sha256;
use siem_contracts::settings::find_record;
use siem_contracts::{AlertKind, RawObjectRef, RawObjectStatus, SourceId, kv_keys};

use crate::promotion::{USELESS, versions_of};
use crate::{MINUTE_MS, SOURCES, World, source};

/// To the author. The reviewer gets at most as many.
const MAX_QUESTIONS: usize = 4;

pub fn is_about_a_parser(question: &Question) -> bool {
    question.output_schema["properties"].get("answer").is_some()
}

pub fn is_a_parser_review(question: &Question) -> bool {
    question.output_schema["properties"].get("review").is_some()
}

/// Of a model that is as moody as the author. The same question has the same answer.
pub fn opinion(question: &Question) -> Value {
    let review = match choice(question, 6) {
        0 => json!({ "action": "something else" }),
        1 | 2 => json!({ "action": "object", "objections": ["I do not like it"] }),
        3 => json!({ "action": "agree", "confidence": "low", "remarks": "" }),
        _ => json!({ "action": "agree", "confidence": "high", "remarks": "" }),
    };
    json!({ "review": review })
}

fn choice(question: &Question, choices: u8) -> u8 {
    sha256(question.data.as_bytes()).as_bytes()[0] % choices
}

/// Does everything that a real model could do, also what it should not. The same question has the same answer.
pub fn proposed_parser(question: &Question) -> Value {
    let syslog = STARTER_PARSERS.iter().find(|it| it.source_id == "syslog");
    let good = format!("# Repaired\n{}", syslog.unwrap().program);
    let answer = match choice(question, 8) {
        0 => json!({ "action": "give_up", "reason": "it is no log" }),
        1 => json!({ "action": "something else" }),
        2 => proposal("this does not compile", "1.3.0"),
        3 => proposal(USELESS, "1.3.0"),
        4 => proposal(&good, "another version"),
        _ => proposal(&good, "1.3.0"),
    };
    json!({ "answer": answer })
}

fn proposal(program: &str, version: &str) -> Value {
    let expectations = [0, 1].map(|sample| {
        let field = json!({ "event": 0, "path": "ocsf.metadata.version", "value": version });
        json!({ "sample": sample, "events": 1, "fields": [field] })
    });
    json!({ "action": "propose", "program": program, "expectations": expectations, "answer_to_reviewer": "" })
}

async fn unread_logs(world: &World, source_id: &SourceId) -> Option<(UnreadLogs, SourceCondition)> {
    let unread = unread_logs_of(&*world.kv, source_id).await.unwrap()?;
    let condition = unread.condition(active_seq(world, source_id).await);
    Some((unread, condition))
}

async fn active_seq(world: &World, source_id: &SourceId) -> u64 {
    let versions = versions_of(&*world.kv, source_id).await;
    versions[0].promotion_seq.get()
}

/// How many sources a model or a replay could still help.
pub async fn waiting_repairs(world: &World) -> usize {
    let mut count = 0;
    for source_id in SOURCES.map(source) {
        let unread = unread_logs(world, &source_id).await;
        let is_waiting = |(_, condition)| condition != SourceCondition::Hopeless;
        count += usize::from(unread.is_some_and(is_waiting));
    }
    count
}

pub async fn check_repairs(world: &World) {
    check_questions(&world.journal.repairs.all());
    let news = world.journal.alerts.of(AlertKind::ParserRepair);
    let heard = |title: String| news.values().any(|alert| *alert.title == *title);
    for source_id in SOURCES.map(source) {
        let name = source_id.as_str();
        let has_unread = check_unread_files(world, &source_id).await;
        match unread_logs(world, &source_id).await {
            None => assert!(!has_unread, "the unread logs of {name} are forgotten"),
            Some((unread, _)) => {
                assert!(unread.causes.iter().all(|cause| cause.given_up.is_some()));
                let cannot = heard(format!("Some logs of {name} cannot be read"))
                    || heard(format!(
                        "Some logs of {name} have a time that cannot be right"
                    ));
                let waits = heard(format!("A new parser for {name} waits for you"));
                assert!(cannot || waits, "nobody knows that {name} needs a person");
            }
        }
        let versions = versions_of(&*world.kv, &source_id).await;
        if versions.iter().any(|it| it.written_by_ai == Some(true)) {
            assert!(heard(format!("{name} has a new version of its parser")));
            let tests = parser_tests(&*world.kv, &source_id).await.unwrap();
            assert!(!tests.is_empty(), "a repair of {name} kept no test");
        }
    }
}

/// Whatever is still unread was tried by the parser that is active now. Returns whether there is any.
async fn check_unread_files(world: &World, source_id: &SourceId) -> bool {
    let active_seq = active_seq(world, source_id).await;
    let mut has_unread = false;
    for file in world.journal.raw_files.all() {
        let RawObjectRef {
            source_id: of,
            path,
            ..
        } = &file.reference;
        if of != source_id || file.is_deleted || !file.is_announced {
            continue;
        }
        let key = kv_keys::raw_object_status(source_id, path);
        let status: RawObjectStatus = find_record(&*world.kv, &key).await.unwrap().unwrap();
        if status
            .record_states
            .states()
            .contains(&RecordState::Pending)
        {
            assert_eq!(
                status.promotion_seq, active_seq,
                "{path:?} was not read again"
            );
            has_unread = true;
        }
    }
    has_unread
}

/// The clock stands still during a repair. Only the logs of one source ever fail.
fn check_questions(asked_at: &[i64]) {
    let mut repairs: BTreeMap<i64, usize> = BTreeMap::new();
    for at in asked_at {
        *repairs.entry(*at).or_default() += 1;
    }
    assert!(repairs.values().all(|count| *count <= MAX_QUESTIONS));
    let times: Vec<&i64> = repairs.keys().collect();
    for pair in times.windows(2) {
        let pause = pair[1] - pair[0];
        assert!(pause >= 30 * MINUTE_MS, "a parser was repaired too often");
    }
}
