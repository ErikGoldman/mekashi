//! 300 groups of weak signals with the right verdict for each, to measure how well a model reviews groups.
//!
//! They come from 100 stories. **A model drafted the stories and their labels, and no person has agreed to them yet.**
//! Nothing in them comes from a real system. Some rules exist only here.

mod harmless;
mod incidents;

use serde_json::json;
use siem_contracts::Signal;
use siem_contracts::identity::sha256;

pub struct Story {
    pub name: &'static str,
    /// Why the label is right.
    pub why: &'static str,
    /// The entity that all signals share: a type and a value.
    about: &'static str,
    /// Each has a time, a severity, a source, a rule and how many events matched. More entities can follow after a plus.
    signals: &'static [&'static str],
}

pub struct WeakGroup {
    pub name: String,
    pub is_incident: bool,
    pub why: &'static str,
    /// In the order in which they come.
    pub signals: Vec<Signal>,
}

#[derive(Clone, Copy)]
enum Variant {
    AsWritten,
    OtherNamesAndDay,
    /// And something harmless is among them.
    NewestFirst,
}

/// They say nothing about who somebody is, so another one changes no verdict.
const OTHER_NAMES: [(&str, &str); 7] = [
    ("alice", "priya.shah"),
    ("bob", "tomasz.k"),
    ("carol", "j.okafor"),
    ("dave", "lwilliams"),
    ("web-", "app-prod-"),
    ("203.0.113.", "198.51.100."),
    ("10.0.", "172.16."),
];
const HARMLESS: &str = "12:00 informational google_workspace browser_updated 1";

/// The incidents come first.
#[must_use]
pub fn weak_groups() -> Vec<WeakGroup> {
    let incidents = incidents::STORIES.iter().map(|story| (story, true));
    let harmless = harmless::STORIES.iter().map(|story| (story, false));
    let variants = |(story, is_incident): (&Story, bool)| {
        [
            ("", Variant::AsWritten),
            (", other names", Variant::OtherNamesAndDay),
            (", newest first", Variant::NewestFirst),
        ]
        .map(|(suffix, variant)| WeakGroup {
            name: format!("{}{suffix}", story.name),
            is_incident,
            why: story.why,
            signals: signals(story, variant),
        })
    };
    incidents.chain(harmless).flat_map(variants).collect()
}

fn signals(story: &Story, variant: Variant) -> Vec<Signal> {
    let written = |day: &str, line: &str| signal(day, line, story.about);
    let lines = story.signals.iter();
    match variant {
        Variant::AsWritten => lines.map(|line| written("2026-01-15", line)).collect(),
        Variant::OtherNamesAndDay => {
            let about = with_other_names(story.about);
            lines
                .map(|line| signal("2026-02-03", &with_other_names(line), &about))
                .collect()
        }
        Variant::NewestFirst => lines
            .chain([&HARMLESS])
            .rev()
            .map(|line| written("2026-01-15", line))
            .collect(),
    }
}

fn with_other_names(text: &str) -> String {
    OTHER_NAMES
        .iter()
        .fold(text.to_owned(), |text, (old, new)| text.replace(old, new))
}

fn signal(day: &str, line: &str, about: &str) -> Signal {
    let (found, others) = line.split_once(" + ").unwrap_or((line, ""));
    let words: Vec<&str> = found.split(' ').collect();
    let [time, severity, source_id, rule_id, matched] = words[..] else {
        panic!("a signal has five words: {line}");
    };
    let matched: usize = matched.parse().expect("it is how many events matched");
    let mut event_ids: Vec<_> = (0..matched)
        .map(|event| sha256(format!("{day} {line} {about} {event}").as_bytes()))
        .collect();
    event_ids.sort();
    let mut entities: Vec<(&str, &str)> = [about]
        .into_iter()
        .chain(others.split(", ").filter(|other| !other.is_empty()))
        .map(|entity| entity.split_once(' ').expect("a type and a value"))
        .collect();
    entities.sort_unstable();
    let entities = entities.into_iter();
    let signal_id = sha256(format!("{day} {line} {about}").as_bytes());
    let signal = json!({
        "schema_version": 1,
        "trace_id": &signal_id.as_str()[..32],
        "signal_id": signal_id,
        "rule_id": rule_id,
        "rule_version": 1,
        "window": { "start": format!("{day}T00:00:00.000Z"), "end": format!("{day}T23:59:59.000Z") },
        "event_ids": event_ids,
        "source_id": source_id,
        "entities": entities.map(|(type_, value)| json!({ "type": type_, "value": value })).collect::<Vec<_>>(),
        "severity": severity,
        "mandatory_alert": false,
        "event_time": format!("{day}T{time}:00.000Z"),
        "is_replay": false,
    });
    serde_json::from_value(signal).unwrap_or_else(|error| panic!("{line}: {error}"))
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use siem_contracts::Severity;

    use super::weak_groups;

    #[test]
    fn there_are_300_different_groups_and_half_are_incidents() {
        let groups = weak_groups();
        let names: BTreeSet<&str> = groups.iter().map(|group| group.name.as_str()).collect();
        assert_eq!((groups.len(), names.len()), (300, 300));
        assert_eq!(groups.iter().filter(|group| group.is_incident).count(), 150);
    }

    /// Otherwise the scores would say nothing about how well a model reads the signals.
    #[test]
    fn the_severity_alone_does_not_tell_the_verdict() {
        let is_medium = |severity| severity == Severity::Medium;
        let groups = weak_groups().into_iter().filter(|group| {
            let has_medium = group.signals.iter().any(|it| is_medium(it.severity));
            has_medium != group.is_incident
        });
        let wrong = groups.count();
        assert!(wrong >= 50, "it is wrong for only {wrong} groups");
    }
}
