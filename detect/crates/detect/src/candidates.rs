use std::collections::BTreeMap;

use siem_contracts::decisions;
use siem_contracts::interfaces::{GroupCounts, KvKey};
use siem_contracts::{Event, TimeWindow};

use crate::fields::Fields;
use crate::look::Groups;
use crate::rule::{Group, Rule};
use crate::seen_event::SeenEvent;

/// Events that belong together for one rule, with at least one new event among them.
pub(crate) struct Candidate {
    pub rule: Rule,
    pub window: TimeWindow,
    /// The oldest first.
    pub events: Vec<SeenEvent>,
    /// Where the running counts of the group are, if it has some.
    pub counts: Option<KvKey>,
}

/// What a rule finds of one group in some new events.
#[derive(Default)]
pub(crate) struct NewInGroup {
    pub events: Vec<SeenEvent>,
    pub counts: GroupCounts,
}

impl Candidate {
    fn new(
        rule: &Rule,
        window: TimeWindow,
        mut events: Vec<SeenEvent>,
        counts: Option<KvKey>,
    ) -> Self {
        events.sort_by(|a, b| (&a.event_time, &a.event_id).cmp(&(&b.event_time, &b.event_id)));
        Self {
            rule: rule.clone(),
            window,
            events,
            counts,
        }
    }

    pub fn question(&self) -> decisions::Candidate {
        decisions::Candidate {
            is_mandatory: self.rule.mandatory_alert,
            at_least: self.rule.at_least(),
            events: self.events.iter().map(|event| event.role).collect(),
        }
    }
}

/// What the rules have to look at because of new events. A retry finds the same if no other event came.
pub(crate) fn find_candidates(groups: &Groups, new: &[Event]) -> Vec<Candidate> {
    let new = with_fields(new);
    let mut candidates = Vec::new();
    for (place, rule) in groups.rules.iter().enumerate() {
        if rule.after.is_none() {
            candidates.extend(single_events(rule, &new));
            continue;
        }
        for (window, changed) in changed_groups(rule, &new) {
            let read = changed.into_keys().filter_map(|group| {
                let read = groups.read.get(&(place, window.clone(), group))?.clone();
                Some(Candidate::new(
                    rule,
                    window.clone(),
                    read.events,
                    Some(read.counts),
                ))
            });
            candidates.extend(read);
        }
    }
    candidates
}

/// What a rule finds in these events alone.
pub(crate) fn candidates_among(rule: &Rule, events: &[Event]) -> Vec<Candidate> {
    let events = with_fields(events);
    if rule.after.is_none() {
        return single_events(rule, &events);
    }
    let groups = changed_groups(rule, &events).into_iter();
    let candidates = groups.flat_map(|(window, groups)| {
        let groups = groups.into_values();
        groups.map(move |group| Candidate::new(rule, window.clone(), group.events, None))
    });
    candidates.collect()
}

fn with_fields(events: &[Event]) -> Vec<(Fields<'_>, &Event)> {
    events
        .iter()
        .map(|event| (Fields::of(event), event))
        .collect()
}

fn single_events(rule: &Rule, new: &[(Fields, &Event)]) -> Vec<Candidate> {
    let candidates = new.iter().filter_map(|(fields, event)| {
        let seen = SeenEvent::new(rule.role_of(fields)?, event);
        let window = rule.window_of(&event.event_time)?;
        Some(Candidate::new(rule, window, vec![seen], None))
    });
    candidates.collect()
}

/// Only a group with a new event can have a new match. Returns what is new in each.
pub(crate) fn changed_groups(
    rule: &Rule,
    new: &[(Fields, &Event)],
) -> BTreeMap<TimeWindow, BTreeMap<Group, NewInGroup>> {
    let mut changed: BTreeMap<_, BTreeMap<_, NewInGroup>> = BTreeMap::new();
    for (fields, event) in new {
        if let Some(role) = rule.role_of(fields)
            && let Some(group) = rule.group_of(fields)
            && let Some(window) = rule.window_of(&event.event_time)
        {
            let groups = changed.entry(window).or_default();
            let group = groups.entry(group).or_default();
            group.events.push(SeenEvent::new(role, event));
            group.counts.counting += u64::from(role.counts());
            group.counts.completing += u64::from(role.completes());
        }
    }
    changed
}
