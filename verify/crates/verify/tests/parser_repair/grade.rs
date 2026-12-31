use parsers::ParsedEvent;
use serde_json::Value;
use verify::changed_formats::{ChangedFormat, ChangedLog};
use verify::world::World;

/// What became of the logs of one format.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Grade {
    Repaired,
    /// Some logs still cannot be read, and why. They are recorded as failures, so a person can help.
    NotRepaired(String),
    /// All are there, but an event does not say what the log says.
    Wrong(String),
    /// Some events are missing and nobody would know. This must never happen.
    Lost(String),
}

struct StoredEvent {
    time: String,
    ocsf: Value,
    unmapped: Value,
}

pub async fn grade(world: &World, format: &ChangedFormat, old: &str, changed: &[String]) -> Grade {
    let old_log = ChangedLog {
        body: format.old_log.clone(),
        before: format.old_log.clone(),
        keeps_milliseconds: true,
    };
    let logs = std::iter::once(&old_log).chain(&format.changed_logs);
    let record_ids = std::iter::once(old).chain(changed.iter().map(String::as_str));
    let mut grades = Vec::new();
    for (log, record_id) in logs.zip(record_ids) {
        grades.push(grade_log(world, format.source_id, log, record_id).await);
    }
    worst(grades)
}

fn worst(grades: Vec<Grade>) -> Grade {
    let badness = |grade: &Grade| match grade {
        Grade::Repaired => 0,
        Grade::NotRepaired(_) => 1,
        Grade::Wrong(_) => 2,
        Grade::Lost(_) => 3,
    };
    let worst = grades.into_iter().max_by_key(badness);
    worst.expect("each format has logs")
}

async fn grade_log(world: &World, source_id: &str, log: &ChangedLog, record_id: &str) -> Grade {
    let expected = log.expected_events(source_id);
    let stored = stored_events(world, record_id).await;
    if stored.is_empty() && has_recorded_failure(world, record_id).await {
        return Grade::NotRepaired(why_unread(world, source_id).await);
    }
    if stored.len() < expected.len() {
        let (found, wanted) = (stored.len(), expected.len());
        return Grade::Lost(format!("{found} of {wanted} events of {record_id}"));
    }
    if stored.len() > expected.len() {
        return Grade::Wrong(format!("too many events of {record_id}"));
    }
    let mut problems = expected
        .iter()
        .zip(&stored)
        .filter_map(|(expected, stored)| difference(expected, stored));
    problems.next().map_or(Grade::Repaired, Grade::Wrong)
}

async fn stored_events(world: &World, record_id: &str) -> Vec<StoredEvent> {
    let sql = format!(
        "SELECT event_time, ocsf, unmapped FROM events_current WHERE record_id = '{record_id}' ORDER BY position"
    );
    let rows = world.query(&sql).await.into_iter();
    let events = rows.map(|row| {
        let [time, ocsf, unmapped] = row.try_into().expect("three columns");
        let json = |column: Value| serde_json::from_str(column.as_str().unwrap()).unwrap();
        StoredEvent {
            time: time.as_str().unwrap().to_owned(),
            ocsf: json(ocsf),
            unmapped: json(unmapped),
        }
    });
    events.collect()
}

async fn has_recorded_failure(world: &World, record_id: &str) -> bool {
    let sql = format!("SELECT count(*) FROM parse_failures WHERE record_id = '{record_id}'");
    world.query(&sql).await[0][0] != 0
}

async fn why_unread(world: &World, source_id: &str) -> String {
    let parsers = world.get(&format!("/api/parsers/{source_id}")).await;
    parsers["unread"]["causes"][0]["given_up"].to_string()
}

/// A model may add information and choose other names in `unmapped`. All that the old parser found has to be there.
fn difference(expected: &ParsedEvent, stored: &StoredEvent) -> Option<String> {
    if stored.time != expected.event_time.as_str() {
        let (is, should) = (&stored.time, expected.event_time.as_str());
        return Some(format!("event_time is {is} and not {should}"));
    }
    let ocsf = serde_json::to_value(&expected.ocsf).unwrap();
    let wrong = leaves(&ocsf).into_iter().find_map(|(path, value)| {
        let is = stored.ocsf.pointer(&path);
        (is != Some(value)).then(|| format!("ocsf{path} is {is:?} and not {value}"))
    });
    wrong.or_else(|| {
        let kept: Vec<String> = [&stored.ocsf, &stored.unmapped]
            .into_iter()
            .flat_map(leaves)
            .map(|(_, value)| as_text(value))
            .collect();
        let unmapped = Value::from(expected.unmapped.clone());
        let lost = leaves(&unmapped)
            .into_iter()
            .find(|(_, value)| !value.is_null() && !kept.contains(&as_text(value)));
        lost.map(|(path, value)| format!("{value} of unmapped{path} is nowhere"))
    })
}

/// A model may keep a number as text.
fn as_text(value: &Value) -> String {
    value
        .as_str()
        .map_or_else(|| value.to_string(), str::to_owned)
}

/// Everything that is not a list or an object, with its JSON pointer.
fn leaves(value: &Value) -> Vec<(String, &Value)> {
    let children: Vec<(String, &Value)> = match value {
        Value::Object(fields) => fields.iter().map(|(name, it)| (name.clone(), it)).collect(),
        Value::Array(items) => (0..).map(|n: usize| n.to_string()).zip(items).collect(),
        leaf => return vec![(String::new(), leaf)],
    };
    let below = children.into_iter().flat_map(|(name, child)| {
        let leaves = leaves(child).into_iter();
        leaves.map(move |(path, leaf)| (format!("/{name}{path}"), leaf))
    });
    below.collect()
}
