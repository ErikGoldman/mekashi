use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use siem_contracts::identity::event_id;
use siem_contracts::{Event, Id, Timestamp};

use crate::{Rule, RuleTrials, TrialError};

/// Many more than any count that a rule should wait for.
const MAX_EVENTS: usize = 2_000;
/// Every window starts here, so the events of a test are never in two of them.
const MIDNIGHT_UNIX_MS: i64 = 1_768_435_200_000;

/// Parsed events that show what a rule is for. Nothing like them has to have arrived yet, and they stay right when a source
/// changes the format of its logs.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RuleTests {
    /// The rule has to give a signal for each of them.
    pub finds: Vec<RuleTest>,
    /// The rule must give no signal for any of them.
    pub ignores: Vec<RuleTest>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RuleTest {
    /// What happens, in a few words.
    pub about: String,
    /// One after the other, all within two seconds.
    pub events: Vec<TestEvent>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TestEvent {
    /// See [`fields_of`].
    pub fields: Value,
    /// How often it happens, for rules that count.
    #[serde(default = "once")]
    pub times: usize,
}

fn once() -> usize {
    1
}

#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct TestResult {
    pub about: String,
    pub should_find: bool,
    pub outcome: TestOutcome,
}

#[derive(Clone, Debug, PartialEq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum TestOutcome {
    Passed,
    /// The rule gave no signal although it should, or the other way round.
    Wrong {
        signals: usize,
    },
    /// These are no events that a parser could make.
    Invalid {
        problem: String,
    },
}

/// What a rule sees of an event: the OCSF fields, and everything else under `unmapped`.
pub fn fields_of(event: &Event) -> Value {
    let mut fields = serde_json::to_value(&event.ocsf).expect("OCSF fields are valid JSON");
    fields["unmapped"] = Value::Object(event.unmapped.clone());
    fields
}

impl RuleTrials {
    /// In the order of the tests, those that should find something first. The detector's own program decides.
    pub async fn test(
        &self,
        rule: &Rule,
        tests: &RuleTests,
    ) -> Result<Vec<TestResult>, TrialError> {
        let finds = tests.finds.iter().map(|test| (test, true));
        let ignores = tests.ignores.iter().map(|test| (test, false));
        let mut results = Vec::new();
        for (test, should_find) in finds.chain(ignores) {
            let outcome = match test.each_event(rule) {
                Err(problem) => TestOutcome::Invalid { problem },
                Ok(events) => match self.matches_among(rule, &events).await?.len() {
                    signals if (signals > 0) == should_find => TestOutcome::Passed,
                    signals => TestOutcome::Wrong { signals },
                },
            };
            results.push(TestResult {
                about: test.about.clone(),
                should_find,
                outcome,
            });
        }
        Ok(results)
    }
}

impl TestResult {
    pub fn is_passed(&self) -> bool {
        self.outcome == TestOutcome::Passed
    }
}

impl RuleTests {
    pub fn is_empty(&self) -> bool {
        self.finds.is_empty() && self.ignores.is_empty()
    }
}

impl RuleTest {
    fn each_event(&self, rule: &Rule) -> Result<Vec<Event>, String> {
        let times = self.events.iter().map(|event| event.times);
        let count = times.fold(0_usize, usize::saturating_add);
        if count == 0 || count > MAX_EVENTS {
            return Err(format!(
                "it has {count} events. From 1 to {MAX_EVENTS} are allowed"
            ));
        }
        let mut events = Vec::new();
        for (number, event) in self.events.iter().enumerate() {
            let problem = |problem: String| format!("event {}: {problem}", number + 1);
            for _ in 0..event.times {
                events.push(event.at_place(rule, events.len()).map_err(problem)?);
            }
        }
        Ok(events)
    }
}

impl TestEvent {
    /// Each comes a millisecond after the one before it.
    fn at_place(&self, rule: &Rule, place: usize) -> Result<Event, String> {
        let Value::Object(mut ocsf) = self.fields.clone() else {
            return Err("it is no JSON object with fields".to_owned());
        };
        let unmapped = ocsf.remove("unmapped");
        let unmapped = unmapped.unwrap_or_else(|| Value::Object(Map::new()));
        let place = i64::try_from(place).expect("there are not that many");
        let time = Timestamp::from_unix_ms(MIDNIGHT_UNIX_MS + place).expect("a day in 2026");
        let record_id = Id::try_from("test").expect("letters");
        let event = json!({
            "schema_version": 1,
            "trace_id": "0".repeat(32),
            "event_id": event_id(&record_id, place.unsigned_abs()),
            "record_id": record_id,
            "position": place,
            "raw_object_id": "test",
            "source_id": rule.source_id,
            "parser_id": "test",
            "promotion_seq": 1,
            "event_time": time,
            "received_at": time,
            "ocsf": ocsf,
            "entities": [],
            "indexed_values": [],
            "unmapped": unmapped,
        });
        serde_json::from_value(event).map_err(|error| error.to_string())
    }
}
