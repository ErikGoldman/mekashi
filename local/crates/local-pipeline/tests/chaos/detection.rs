//! What Detection must have said once everything has come to an end.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::sync::Arc;

use async_trait::async_trait;
use detect::{
    Arrivals, EventFilter, Rule, RuleBook, StoredEvents, StoredObject, rules_were_first_read_at,
};
use parsers::read_events;
use serde_json::json;
use siem_contracts::identity::signal_id;
use siem_contracts::interfaces::BlobStore;
use siem_contracts::testing::MemoryBlobStore;
use siem_contracts::{
    AlertKind, Event, ExpectedSender, Id, Result, Sha256, Signal, SourceId, TableName, TimeWindow,
    Timestamp, TraceId,
};
use storage::testing::MemoryTables;

use crate::{MINUTE_MS, World};

const AT_LEAST: usize = 2;
const COUNTING_RULES: [&str; 2] = ["after_failures", "many_logins"];
const USERS: [&str; 3] = ["alice", "bob", "carol"];

/// Hides second copies, as the view of the real tables does.
pub struct EventsInMemory {
    pub tables: Arc<MemoryTables>,
    pub blobs: Arc<MemoryBlobStore>,
}

impl EventsInMemory {
    async fn all(&self) -> Result<Vec<Event>> {
        let mut events = Vec::new();
        for file in self.tables.files(TableName::Events) {
            events.extend(read_events(self.blobs.get(&file.path).await?).unwrap());
        }
        Ok(events)
    }

    async fn current(&self) -> Result<Vec<Event>> {
        Ok(current(self.all().await?))
    }
}

fn current(events: Vec<Event>) -> Vec<Event> {
    let mut newest: BTreeMap<Sha256, Event> = BTreeMap::new();
    for event in events {
        let known = newest.get(&event.event_id);
        if known.is_none_or(|known| known.promotion_seq < event.promotion_seq) {
            newest.insert(event.event_id.clone(), event);
        }
    }
    newest.into_values().collect()
}

#[async_trait]
impl StoredEvents for EventsInMemory {
    async fn of_raw_objects(
        &self,
        raw_objects: &[StoredObject],
        _: &TraceId,
    ) -> Result<HashMap<Id, Vec<Event>>> {
        let events = self.all().await?;
        let current = current(events.clone());
        let of_one = |raw_object_id: &Id| {
            let own = events
                .iter()
                .filter(|event| event.raw_object_id == *raw_object_id);
            let own: HashSet<&Sha256> = own.map(|event| &event.event_id).collect();
            let current = current.iter();
            current
                .filter(|event| own.contains(&event.event_id))
                .cloned()
                .collect()
        };
        let raw_object_ids: Vec<_> = raw_objects.iter().map(|it| &it.raw_object_id).collect();
        Ok(raw_object_ids
            .iter()
            .map(|id| ((*id).clone(), of_one(id)))
            .collect())
    }

    async fn in_window(
        &self,
        source_id: &SourceId,
        window: &TimeWindow,
        _: &EventFilter,
        _: &TraceId,
    ) -> Result<Vec<Event>> {
        let current = self.current().await?.into_iter();
        let inside = current.filter(|event| {
            let time = &event.event_time;
            event.source_id == *source_id && *time >= window.start && *time < window.end
        });
        Ok(inside.collect())
    }

    async fn newest_since(
        &self,
        source_id: &SourceId,
        since: &Timestamp,
        _: &TraceId,
    ) -> Result<Option<Timestamp>> {
        let events = self.all().await?.into_iter();
        let own = events.filter(|event| event.source_id == *source_id);
        let times = own.map(|event| event.event_time);
        Ok(times.filter(|time| time >= since).max())
    }
}

#[async_trait]
impl Arrivals for EventsInMemory {
    async fn last_arrivals(
        &self,
        senders: &[ExpectedSender],
        _: &TraceId,
    ) -> Result<Vec<Option<Timestamp>>> {
        let events = self.all().await?;
        let counts = self.tables.rows(TableName::StageStats);
        let of = |sender: &ExpectedSender| {
            let own = counts.iter().filter(|count| {
                count["stage"] == "ingest" && count["source_id"] == sender.source_id.as_str()
            });
            let has_entity = |raw_object_id: &str| {
                sender.entity.as_ref().is_none_or(|entity| {
                    let own = events.iter().filter(|e| *e.raw_object_id == *raw_object_id);
                    own.flat_map(|event| &event.entities).any(|it| it == entity)
                })
            };
            let own = own.filter(|count| has_entity(count["stat_id"].as_str().unwrap()));
            let arrivals = own.map(|count| count["window"]["end"].as_str().unwrap());
            arrivals.max().map(|arrival| arrival.parse().unwrap())
        };
        Ok(senders.iter().map(of).collect())
    }
}

/// One needs several events before another kind, one needs several of one kind, and one alerts people. The weak ones make slow attacks, because all logs are
/// about the same machine.
pub fn chaos_rules() -> Vec<Rule> {
    let after_failures = json!({
        "rule_id": "after_failures", "rule_version": 1, "title": "Login after failures",
        "source_id": "syslog", "severity": "high", "mandatory_alert": false, "window_seconds": 600,
        "match": { "fields": { "class_uid": 3002, "status_id": 1 } },
        "after": {
            "at_least": AT_LEAST,
            "match": { "fields": { "class_uid": 3002, "status_id": 2 } },
            "same": [["user.name"]],
        },
    });
    let carol = json!({
        "rule_id": "carol", "rule_version": 1, "title": "Carol is here",
        "source_id": "syslog", "severity": "low", "mandatory_alert": true, "window_seconds": 60,
        "match": { "fields": { "user.name": "carol", "status_id": 1 } },
    });
    let many_logins = json!({
        "rule_id": "many_logins", "rule_version": 1, "title": "Many logins",
        "source_id": "syslog", "severity": "high", "mandatory_alert": false, "window_seconds": 600,
        "match": { "fields": { "class_uid": 3002 } },
        "after": {
            "at_least": AT_LEAST,
            "match": { "fields": { "class_uid": 3002 } },
            "same": [["user.name"]],
        },
    });
    let failed = |user: &str| {
        json!({
            "rule_id": format!("{user}_failed"), "rule_version": 1, "title": "Somebody failed",
            "source_id": "syslog", "severity": "low", "mandatory_alert": false, "window_seconds": 60,
            "match": { "fields": { "user.name": user, "status_id": 2 } },
        })
    };
    let rules = [
        after_failures,
        many_logins,
        carol,
        failed("bob"),
        failed("carol"),
    ];
    let rules = rules.map(|rule| Rule::from_json(&rule.to_string()).unwrap());
    rules.into()
}

pub async fn count_every_log(world: &World) {
    let rules = RuleBook {
        kv: world.kv.clone(),
        starter: chaos_rules(),
    };
    let before_all_logs = "2026-01-01T00:00:00.000Z".parse().unwrap();
    let first_read = rules_were_first_read_at(&rules, &before_all_logs).await;
    first_read.unwrap();
}

/// The number is the port, which is how a check finds the log again. Each day gives a user another group.
pub fn login_line(number: u64, random: &mut fastrand::Rng) -> String {
    let user = random.choice(USERS).unwrap();
    let result = if random.bool() { "Accepted" } else { "Failed" };
    let day = random.u32(12..=15);
    let (minute, second) = (random.u32(0..30), random.u32(0..60));
    format!(
        "<38>1 2026-01-{day}T10:{minute:02}:{second:02}Z host sshd 1 - - \
         {result} password for {user} from 203.0.113.9 port {number} ssh2"
    )
}

/// Every match among the events that are there in the end was reported to everybody.
pub async fn check_detection(world: &World) {
    let events = world.stored_events().current().await.unwrap();
    let expected = expected_signals(&events);
    let signals: Vec<Signal> = world.journal.signals.all();
    let alerts = world.journal.alerts.of(AlertKind::MandatoryAlert);

    let told = ids(signals.iter().map(|signal| signal.signal_id.as_str()));
    let missing: Vec<_> = expected
        .iter()
        .filter(|(signal_id, group)| {
            !told.contains(*signal_id) && !has_another_match(group, &signals, &events)
        })
        .collect();
    assert!(missing.is_empty(), "Scoring never heard of {missing:?}");
    let alerted = ids(alerts.keys().map(String::as_str));
    let mandatory = signals.iter().filter(|signal| signal.mandatory_alert);
    let missing: Vec<_> = mandatory
        .filter(|signal| !alerted.contains(signal.signal_id.as_str()))
        .collect();
    assert!(missing.is_empty(), "people never heard of {missing:?}");
    // An alert goes out before anything else. If the detector stops then and the log gets another time, Scoring hears only
    // of the match with the new time.
    let unknown: Vec<_> = alerted.difference(&told).collect();
    let still_there: Vec<_> = unknown
        .iter()
        .filter(|id| expected.contains_key(**id))
        .collect();
    assert!(
        still_there.is_empty(),
        "only people heard of {still_there:?}"
    );

    let rows = world.tables.rows(TableName::Signals);
    let stored = ids(rows.iter().map(|row| row["signal_id"].as_str().unwrap()));
    // Storage can know more: a late event can change a match before Scoring hears of it.
    let unknown: Vec<_> = told.difference(&stored).collect();
    assert!(
        unknown.is_empty(),
        "Scoring knows of {unknown:?}, but nobody can load them"
    );
    assert_eq!(rows.len(), stored.len(), "a signal is stored twice");
    let entities = world.tables.rows(TableName::SignalEntities);
    let fields = ["signal_id", "entity_type", "entity_value"];
    let rows = entities
        .iter()
        .map(|row| fields.map(|field| row[field].as_str().unwrap()));
    let unique: BTreeSet<_> = rows.collect();
    assert_eq!(unique.len(), entities.len(), "an entity is stored twice");
    for signal in &signals {
        for entity in &signal.entities {
            let row = [
                signal.signal_id.as_str(),
                entity.type_.as_str(),
                entity.value.as_str(),
            ];
            assert!(unique.contains(&row), "{row:?} is not stored");
        }
    }
}

/// The events of a rule that belong together.
#[derive(Debug)]
struct Group {
    rule_id: &'static str,
    user: &'static str,
    window: TimeWindow,
}

/// `core/detection_seam` promises only that each group with a match is reported. After that nobody reads it again, though
/// a late log can make its first match another one.
fn has_another_match(group: &Group, signals: &[Signal], events: &[Event]) -> bool {
    let is_of_user = |id: &Sha256| {
        let event = events.iter().find(|event| event.event_id == *id);
        let user = event.and_then(|event| event.ocsf.extra.get("user"));
        user.is_some_and(|user| user["name"] == group.user)
    };
    COUNTING_RULES.contains(&group.rule_id)
        && signals.iter().any(|signal| {
            *signal.rule_id == *group.rule_id
                && signal.window == group.window
                && signal.event_ids.iter().any(is_of_user)
        })
}

fn ids<'a>(ids: impl Iterator<Item = &'a str>) -> BTreeSet<String> {
    ids.map(str::to_owned).collect()
}

/// The rules once more, written for these logs alone.
fn expected_signals(events: &[Event]) -> BTreeMap<String, Group> {
    let field = |event: &Event, name: &str| event.ocsf.extra.get(name).cloned().unwrap_or_default();
    let mut logins: Vec<_> = events
        .iter()
        .filter(|event| *event.source_id == *"syslog" && event.ocsf.class_uid == 3002)
        .collect();
    logins.sort_by_key(|event| (&event.event_time, &event.event_id));
    let mut expected = BTreeMap::new();
    let mut expect = |rule_id, user, window: &TimeWindow, event_ids: &[Sha256]| {
        let group = Group {
            rule_id,
            user,
            window: window.clone(),
        };
        expected.insert(id_of(rule_id, window, event_ids), group);
    };
    for user in USERS {
        let own = logins
            .iter()
            .filter(|event| field(event, "user")["name"] == user);
        let own: Vec<&&Event> = own.collect();
        let mut windows: BTreeMap<TimeWindow, Vec<&Event>> = BTreeMap::new();
        for event in &own {
            let window = window_of(event, 10 * MINUTE_MS);
            windows.entry(window).or_default().push(event);
        }
        for (window, in_window) in windows {
            if let Some(first) = in_window.get(..=AT_LEAST) {
                let first: Vec<_> = first.iter().map(|event| event.event_id.clone()).collect();
                expect("many_logins", user, &window, &first);
            }
            let mut failed: Vec<Sha256> = Vec::new();
            for event in in_window {
                if field(event, "status_id") == 2 {
                    failed.push(event.event_id.clone());
                } else if failed.len() >= AT_LEAST {
                    failed.push(event.event_id.clone());
                    expect("after_failures", user, &window, &failed);
                    break;
                }
            }
        }
        for event in own {
            let rule_id = match (user, field(event, "status_id").as_u64()) {
                ("carol", Some(1)) => "carol",
                ("carol", Some(2)) => "carol_failed",
                ("bob", Some(2)) => "bob_failed",
                _ => continue,
            };
            let window = window_of(event, MINUTE_MS);
            let event_ids = std::slice::from_ref(&event.event_id);
            expect(rule_id, user, &window, event_ids);
        }
    }
    expected
}

fn window_of(event: &Event, length_ms: i64) -> TimeWindow {
    let start = event.event_time.unix_ms().unwrap() / length_ms * length_ms;
    let time = |ms| Timestamp::from_unix_ms(ms).unwrap();
    TimeWindow {
        start: time(start),
        end: time(start + length_ms),
    }
}

fn id_of(rule_id: &str, window: &TimeWindow, event_ids: &[Sha256]) -> String {
    signal_id(&rule_id.parse().unwrap(), 1, window, event_ids, &[]).to_string()
}
