use std::collections::{BTreeMap, BTreeSet};

use siem_contracts::decisions::{self, EventRole};
use siem_contracts::{Event, Result, TimeWindow, TraceId};

use crate::fields::Fields;
use crate::look::Windows;
use crate::rule::{Earlier, Group, Rule};

/// Events that belong together for one rule, with at least one new event among them.
pub(crate) struct Candidate {
    pub rule: Rule,
    pub window: TimeWindow,
    /// The oldest first.
    pub events: Vec<(EventRole, Event)>,
}

impl Candidate {
    pub fn question(&self) -> decisions::Candidate {
        decisions::Candidate {
            is_mandatory: self.rule.mandatory_alert,
            at_least: self.rule.at_least(),
            events: self.events.iter().map(|(role, _)| *role).collect(),
        }
    }
}

/// What the rules have to look at because of new events. A retry finds the same if no other event came.
pub(crate) async fn find_candidates(
    windows: &mut Windows<'_>,
    new: &[Event],
    trace_id: &TraceId,
) -> Result<Vec<Candidate>> {
    let new: Vec<_> = new.iter().map(|event| (Fields::of(event), event)).collect();
    let mut candidates = Vec::new();
    for rule in &windows.rules.clone() {
        let Some(after) = &rule.after else {
            candidates.extend(single_events(rule, &new));
            continue;
        };
        for (window, groups) in changed_groups(rule, after, &new) {
            let source_id = &rule.source_id;
            let events = windows.events_in(source_id, &window, trace_id).await?;
            candidates.extend(events_of_groups(rule, after, &window, groups, events));
        }
    }
    Ok(candidates)
}

/// What a rule finds in these events alone.
pub(crate) fn candidates_among(rule: &Rule, events: &[Event]) -> Vec<Candidate> {
    let fields: Vec<_> = events
        .iter()
        .map(|event| (Fields::of(event), event))
        .collect();
    let Some(after) = &rule.after else {
        return single_events(rule, &fields);
    };
    let mut by_window: BTreeMap<TimeWindow, Vec<Event>> = BTreeMap::new();
    for event in events {
        if let Some(window) = rule.window_of(&event.event_time) {
            by_window.entry(window).or_default().push(event.clone());
        }
    }
    let changed = changed_groups(rule, after, &fields).into_iter();
    let candidates = changed.flat_map(|(window, groups)| {
        events_of_groups(rule, after, &window, groups, &by_window[&window])
    });
    candidates.collect()
}

fn single_events(rule: &Rule, new: &[(Fields, &Event)]) -> Vec<Candidate> {
    let candidates = new.iter().filter_map(|(fields, event)| {
        Some(Candidate {
            events: vec![(rule.role_of(fields)?, (*event).clone())],
            window: rule.window_of(&event.event_time)?,
            rule: rule.clone(),
        })
    });
    candidates.collect()
}

/// Only a group with a new event can have a new match.
fn changed_groups(
    rule: &Rule,
    after: &Earlier,
    new: &[(Fields, &Event)],
) -> BTreeMap<TimeWindow, BTreeSet<Group>> {
    let mut changed: BTreeMap<_, BTreeSet<_>> = BTreeMap::new();
    for (fields, event) in new {
        if rule.role_of(fields).is_some()
            && let Some(group) = after.group_of(fields)
            && let Some(window) = rule.window_of(&event.event_time)
        {
            changed.entry(window).or_default().insert(group);
        }
    }
    changed
}

/// `stored` has all events of the window, the new ones too.
fn events_of_groups(
    rule: &Rule,
    after: &Earlier,
    window: &TimeWindow,
    groups: BTreeSet<Group>,
    stored: &[Event],
) -> Vec<Candidate> {
    let mut found: BTreeMap<Group, Vec<_>> = groups
        .into_iter()
        .map(|group| (group, Vec::new()))
        .collect();
    for event in stored {
        let fields = Fields::of(event);
        if let Some(role) = rule.role_of(&fields)
            && let Some(group) = after.group_of(&fields)
            && let Some(events) = found.get_mut(&group)
        {
            events.push((role, event.clone()));
        }
    }
    let candidates = found.into_values().map(|mut events| {
        events.sort_by(|(_, a), (_, b)| {
            (&a.event_time, &a.event_id).cmp(&(&b.event_time, &b.event_id))
        });
        Candidate {
            rule: rule.clone(),
            window: window.clone(),
            events,
        }
    });
    candidates.collect()
}
