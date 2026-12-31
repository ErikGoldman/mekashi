use std::collections::BTreeMap;

use siem_contracts::decisions::{self, EventRole};
use siem_contracts::interfaces::{GroupCounts, KvKey};
use siem_contracts::{Event, Result, TimeWindow, TraceId};

use crate::fields::Fields;
use crate::look::Windows;
use crate::rule::{Group, Rule};

/// Events that belong together for one rule, with at least one new event among them.
pub(crate) struct Candidate {
    pub rule: Rule,
    pub window: TimeWindow,
    /// The oldest first.
    pub events: Vec<(EventRole, Event)>,
    /// Where the running counts of the group are, if it has some.
    pub counts: Option<KvKey>,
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
    for (place, rule) in windows.rules.clone().iter().enumerate() {
        if rule.after.is_none() {
            candidates.extend(single_events(rule, &new));
            continue;
        }
        for (window, changed) in changed_groups(rule, &new) {
            let Some(to_read) = windows.groups_to_read(place, &window) else {
                continue;
            };
            let groups = changed.into_keys().filter_map(|group| {
                let counts = to_read.get(&group)?.clone();
                Some((group, Some(counts)))
            });
            let groups: BTreeMap<_, _> = groups.collect();
            if groups.is_empty() {
                continue;
            }
            let source_id = &rule.source_id;
            let events = windows.events_in(source_id, &window, trace_id).await?;
            candidates.extend(events_of_groups(rule, &window, groups, events));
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
    if rule.after.is_none() {
        return single_events(rule, &fields);
    }
    let mut by_window: BTreeMap<TimeWindow, Vec<Event>> = BTreeMap::new();
    for event in events {
        if let Some(window) = rule.window_of(&event.event_time) {
            by_window.entry(window).or_default().push(event.clone());
        }
    }
    let changed = changed_groups(rule, &fields).into_iter();
    let candidates = changed.flat_map(|(window, groups)| {
        let groups = groups.into_keys().map(|group| (group, None)).collect();
        events_of_groups(rule, &window, groups, &by_window[&window])
    });
    candidates.collect()
}

fn single_events(rule: &Rule, new: &[(Fields, &Event)]) -> Vec<Candidate> {
    let candidates = new.iter().filter_map(|(fields, event)| {
        Some(Candidate {
            events: vec![(rule.role_of(fields)?, (*event).clone())],
            window: rule.window_of(&event.event_time)?,
            rule: rule.clone(),
            counts: None,
        })
    });
    candidates.collect()
}

/// Only a group with a new event can have a new match. Returns what is new in each.
pub(crate) fn changed_groups(
    rule: &Rule,
    new: &[(Fields, &Event)],
) -> BTreeMap<TimeWindow, BTreeMap<Group, GroupCounts>> {
    let mut changed: BTreeMap<_, BTreeMap<_, GroupCounts>> = BTreeMap::new();
    for (fields, event) in new {
        if let Some(role) = rule.role_of(fields)
            && let Some(group) = rule.group_of(fields)
            && let Some(window) = rule.window_of(&event.event_time)
        {
            let groups = changed.entry(window).or_default();
            let counts = groups.entry(group).or_default();
            counts.counting += u64::from(role.counts());
            counts.completing += u64::from(role.completes());
        }
    }
    changed
}

/// `stored` has all events of these groups in the window, the new ones too.
fn events_of_groups(
    rule: &Rule,
    window: &TimeWindow,
    groups: BTreeMap<Group, Option<KvKey>>,
    stored: &[Event],
) -> Vec<Candidate> {
    let mut found: BTreeMap<Group, Vec<_>> = BTreeMap::new();
    for event in stored {
        let fields = Fields::of(event);
        if let Some(role) = rule.role_of(&fields)
            && let Some(group) = rule.group_of(&fields)
            && groups.contains_key(&group)
        {
            found.entry(group).or_default().push((role, event.clone()));
        }
    }
    let candidates = groups.into_iter().map(|(group, counts)| {
        let mut events = found.remove(&group).unwrap_or_default();
        events.sort_by(|(_, a), (_, b)| {
            (&a.event_time, &a.event_id).cmp(&(&b.event_time, &b.event_id))
        });
        Candidate {
            rule: rule.clone(),
            window: window.clone(),
            events,
            counts,
        }
    });
    candidates.collect()
}
