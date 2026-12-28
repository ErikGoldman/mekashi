use serde::Deserialize;
use siem_contracts::identity::{event_id, signal_id};
use siem_contracts::{Entity, Event, Id, Sha256, Signal, TimeWindow, Timestamp};

#[derive(Deserialize)]
struct Vectors {
    event_id: Vec<EventIdVector>,
    signal_id: Vec<SignalIdVector>,
}

#[derive(Deserialize)]
struct EventIdVector {
    record_id: Id,
    position: u64,
    expected: Sha256,
}

#[derive(Deserialize)]
struct SignalIdVector {
    name: String,
    rule_id: Id,
    rule_version: u64,
    window: TimeWindow,
    event_ids: Vec<Sha256>,
    entities: Vec<Entity>,
    expected: Sha256,
}

#[test]
fn identities_match_the_known_answers() {
    let vectors: Vectors =
        serde_json::from_str(include_str!("../../../suite/identity.json")).unwrap();
    for vector in vectors.event_id {
        assert_eq!(
            event_id(&vector.record_id, vector.position),
            vector.expected
        );
    }
    for vector in vectors.signal_id {
        let actual = signal_id(
            &vector.rule_id,
            vector.rule_version,
            &vector.window,
            &vector.event_ids,
            &vector.entities,
        );
        assert_eq!(actual, vector.expected, "{}", vector.name);
    }
}

macro_rules! golden {
    ($source:literal, $file:literal) => {
        serde_json::from_str(include_str!(concat!(
            "../../../fixtures/golden/",
            $source,
            "/",
            $file
        )))
        .unwrap()
    };
}

#[test]
fn golden_events_and_signals_have_the_right_ids() {
    let golden: [(Vec<Event>, Vec<Signal>); 3] = [
        (
            golden!("cloudtrail", "events.json"),
            golden!("cloudtrail", "signals.json"),
        ),
        (
            golden!("google_workspace", "events.json"),
            golden!("google_workspace", "signals.json"),
        ),
        (
            golden!("syslog", "events.json"),
            golden!("syslog", "signals.json"),
        ),
    ];
    for (events, signals) in golden {
        for event in events {
            assert_eq!(event_id(&event.record_id, event.position), event.event_id);
        }
        for signal in signals {
            let actual = signal_id(
                &signal.rule_id,
                signal.rule_version.get(),
                &signal.window,
                &signal.event_ids,
                &signal.entities,
            );
            assert_eq!(actual, signal.signal_id);
        }
    }
}

#[test]
fn timestamps_convert_to_unix_time_and_back() {
    let time = Timestamp::try_from("2026-01-31T09:30:00.250Z").unwrap();
    assert_eq!(time.unix_ms().unwrap(), 1_769_851_800_250);
    assert_eq!(Timestamp::from_unix_ms(1_769_851_800_250).unwrap(), time);
}

#[test]
fn a_day_that_does_not_exist_has_no_unix_time() {
    let time = Timestamp::try_from("2026-02-30T00:00:00.000Z").unwrap();
    assert!(time.unix_ms().is_err());
}
