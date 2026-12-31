//! Finds what a parser read in a log and told nobody about.
//!
//! Each word of the log has to be in one of its events. Two kinds may be missing: words that the parser names itself,
//! such as the names of fields, and parts of times, because an event writes times differently.

use std::collections::BTreeSet;

use serde_json::Value;
use siem_contracts::{Event, Timestamp};

/// The program as text, to see which words it names.
pub(super) struct NamedWords(BTreeSet<String>);

impl NamedWords {
    pub fn of(program: &str) -> Self {
        Self(words(program).collect())
    }

    /// The words of the log that are in none of its events, in the order of the alphabet.
    pub fn left_out(&self, body: &[u8], events: &[Event]) -> BTreeSet<String> {
        let mut kept = BTreeSet::new();
        for event in events {
            let ocsf = serde_json::to_value(&event.ocsf).expect("OCSF fields are valid JSON");
            note_words(&ocsf, &mut kept);
            note_words(&event.unmapped.clone().into(), &mut kept);
        }
        let mut in_log = BTreeSet::new();
        note_words_of_text(&String::from_utf8_lossy(body), &mut in_log);
        let times = Times::of(events);
        let is_told =
            |word: &String| kept.contains(word) || self.0.contains(word) || times.have_part(word);
        in_log.into_iter().filter(|word| !is_told(word)).collect()
    }
}

fn note_words(value: &Value, found: &mut BTreeSet<String>) {
    match value {
        Value::Object(fields) => {
            for (name, value) in fields.iter().filter(|(_, value)| has_content(value)) {
                found.extend(words(name));
                note_words(value, found);
            }
        }
        Value::Array(items) => items.iter().for_each(|item| note_words(item, found)),
        Value::String(text) => note_words_of_text(text, found),
        // The program can write a number differently, such as 1.50.
        Value::Number(number) => found.extend(words(&number.to_string())),
        Value::Bool(value) => {
            found.insert(value.to_string());
        }
        Value::Null => {}
    }
}

/// Parsers leave out fields without any.
fn has_content(value: &Value) -> bool {
    match value {
        Value::Null => false,
        Value::String(text) => !text.is_empty(),
        Value::Array(items) => items.iter().any(has_content),
        Value::Object(fields) => fields.values().any(has_content),
        Value::Bool(_) | Value::Number(_) => true,
    }
}

/// Text can hold JSON, which writes some characters differently, and that again can hold text.
fn note_words_of_text(text: &str, found: &mut BTreeSet<String>) {
    for line in text.lines() {
        match serde_json::from_str(line) {
            Ok(json @ (Value::Object(_) | Value::Array(_))) => note_words(&json, found),
            _ => found.extend(words(line)),
        }
    }
}

fn words(text: &str) -> impl Iterator<Item = String> {
    text.split(|character: char| !character.is_alphanumeric())
        .filter(|word| !word.is_empty())
        .map(str::to_lowercase)
}

/// The times of all events of a log, in the ways that logs write them.
struct Times {
    unix_seconds: BTreeSet<String>,
    /// Such as 2026, 01 and 250. Not the hours, because every number below 24 can be one in some time zone.
    numbers: BTreeSet<String>,
}

impl Times {
    fn of(events: &[Event]) -> Self {
        const MINUTE_MS: i64 = 60_000;
        const DAY_MS: i64 = 24 * 60 * MINUTE_MS;
        /// The local time of the sender can be on another day, or half an hour off.
        const SHIFTS_MS: [i64; 4] = [0, DAY_MS, -DAY_MS, 30 * MINUTE_MS];
        let unix_ms = events
            .iter()
            .map(|event| event.event_time.unix_ms().expect("the runtime checked it"));
        let shifted = unix_ms
            .clone()
            .flat_map(|time| SHIFTS_MS.map(|by| time + by));
        // The first and last days of the calendar have no neighbor.
        let shifted = shifted.filter_map(|time| Timestamp::from_unix_ms(time).ok());
        let numbers = shifted.flat_map(|time| {
            let text = time.as_str().trim_end_matches('Z').to_owned();
            let numbers = text.split(['-', 'T', ':', '.']).map(str::to_owned);
            numbers.collect::<Vec<_>>()
        });
        Self {
            unix_seconds: unix_ms.map(|time| (time / 1000).to_string()).collect(),
            numbers: numbers.collect(),
        }
    }

    /// Such as `jan`, `15t10` or `1768471205250`.
    fn have_part(&self, word: &str) -> bool {
        const NAMES: [&str; 23] = [
            "jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov", "dec",
            "mon", "tue", "wed", "thu", "fri", "sat", "sun", "utc", "gmt", "am", "pm",
        ];
        NAMES.contains(&word)
            || self
                .unix_seconds
                .iter()
                .any(|seconds| is_more_exact(word, seconds))
            || word
                .strip_suffix('z')
                .unwrap_or(word)
                .split('t')
                .all(|number| self.have_number(number))
    }

    fn have_number(&self, number: &str) -> bool {
        const TIME_ZONES: [&str; 2] = ["00", "30"];
        let is_hour = number.parse().is_ok_and(|hour: u32| hour < 24);
        let is_time_zone = number.len() == 4
            && TIME_ZONES.contains(&&number[2..])
            && number[..2].parse().is_ok_and(|hours: u32| hours <= 14);
        let mut numbers = self.numbers.iter();
        is_hour || is_time_zone || numbers.any(|part| is_more_exact(number, part))
    }
}

/// Events keep milliseconds, and a log can be more exact.
fn is_more_exact(number: &str, known: &str) -> bool {
    let digits = number.strip_prefix(known);
    let can_be_a_fraction = known.len() >= 3;
    digits.is_some_and(|more| {
        more.is_empty() || (can_be_a_fraction && more.bytes().all(|it| it.is_ascii_digit()))
    })
}

#[cfg(test)]
mod tests {
    use serde_json::json;
    use siem_contracts::Event;

    use super::NamedWords;

    fn event(message: &str) -> Event {
        let event = json!({
            "schema_version": 1, "trace_id": "0".repeat(32), "event_id": "0".repeat(64), "record_id": "r1",
            "position": 0, "raw_object_id": "0".repeat(64), "source_id": "app", "parser_id": "p1",
            "promotion_seq": 1, "entities": [], "indexed_values": [], "event_time": "2026-01-15T10:05:47.250Z",
            "received_at": "2026-01-15T10:05:48.000Z",
            "ocsf": {
                "category_uid": 0, "class_uid": 0, "activity_id": 0, "type_uid": 0, "severity_id": 1,
                "metadata": { "version": "1.3.0", "product": { "name": "p", "vendor_name": "v" } },
                "message": message,
            },
            "unmapped": {},
        });
        serde_json::from_value(event).unwrap()
    }

    fn left_out(log: &str, message: &str) -> Vec<String> {
        let words = NamedWords::of("message = parse(.body, r'user=(\\w+)')");
        words
            .left_out(log.as_bytes(), &[event(message)])
            .into_iter()
            .collect()
    }

    #[test]
    fn it_finds_each_word_that_nobody_was_told() {
        assert_eq!(
            left_out("user=ann from paris port 105", "ann"),
            ["105", "from", "paris", "port"]
        );
        assert_eq!(left_out("user=ann", "Ann"), [""; 0]);
        assert_eq!(left_out("user=ann\nuser=bob", "ann"), ["bob"]);
    }

    #[test]
    fn it_knows_the_time_in_other_ways_to_write_it() {
        for time in [
            "2026-01-15T10:05:47.250Z",
            "2026-01-15T10:05:47.250123Z",
            "Thu, 15 Jan 2026 23:35:47 +1330",
            "15/Jan/2026:10:05:47 +0000",
            "1768471547",
            "1768471547250",
        ] {
            assert_eq!(
                left_out(&format!("{time} user=ann"), "ann"),
                [""; 0],
                "{time}"
            );
        }
        assert_eq!(left_out("1768471548 user=ann", "ann"), ["1768471548"]);
        assert_eq!(left_out("10:05:59 user=ann", "ann"), ["59"]);
    }

    #[test]
    fn it_reads_json_as_json() {
        let log = json!({ "user": "Zo\u{eb} \"\n", "more": json!({ "user": "x9" }).to_string(), "none": null, "empty": [{}] });
        assert_eq!(left_out(&log.to_string(), "zo\u{eb}"), ["more", "x9"]);
        assert_eq!(left_out(r#"{"user":"Zo\u00eb"}"#, "Zo\u{eb}"), [""; 0]);
    }
}
