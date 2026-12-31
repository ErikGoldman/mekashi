use std::collections::{BTreeMap, HashMap};

use futures::future::try_join_all;
use siem_contracts::decisions::{LookDecision, LookFacts};
use siem_contracts::identity::sha256;
use siem_contracts::interfaces::{GroupCounts, KvKey};
use siem_contracts::settings::find_record;
use siem_contracts::{ErrorKind, Event, InterfaceError, TimeWindow, Timestamp, TraceId};

use crate::Detector;
use crate::candidates::changed_groups;
use crate::fields::Fields;
use crate::findings::unix_ms;
use crate::rule::Group;
use crate::rule_book::ActiveRule;

const DAY_MS: u64 = 24 * 60 * 60 * 1000;
/// Later, the counts of a window can be gone, and its groups are read. Logs of a stream are at most 7 days late, unless
/// a person allows more.
const COUNTS_ARE_THERE_MS: u64 = 8 * DAY_MS;
/// Longer than anybody relies on them.
const COUNTS_ARE_KEPT_MS: u64 = 10 * DAY_MS;
const AT_THE_SAME_TIME: usize = 32;
/// Holds a time for each rule. Its events in a window that starts later are all counted.
const COUNTED_AFTER: &str = "counted_after";

/// Which groups of a window a rule has to read, and where their counts are.
pub(crate) type Groups = BTreeMap<Group, KvKey>;

/// Counts the new events of each group, and says which groups can have a match that nobody knows yet. All others need no
/// query, however many events their window has.
///
/// The proof in `core/detection_seam` needs this order: the rules were read before, and the groups are read later.
pub(crate) struct GroupCounter<'a> {
    pub detector: &'a Detector,
    pub trace_id: &'a TraceId,
}

/// Of one group.
struct NewEvents {
    /// Of the rule.
    place: usize,
    at_least: u32,
    key: KvKey,
    window: TimeWindow,
    group: Group,
    counts: GroupCounts,
    is_every_event_counted: bool,
}

impl GroupCounter<'_> {
    /// By the place of the rule and by window.
    pub async fn groups_to_read(
        &self,
        rules: &[ActiveRule],
        new: &[&Event],
    ) -> Result<BTreeMap<(usize, TimeWindow), Groups>, InterfaceError> {
        // Several raw objects can have the same event.
        let new: HashMap<_, _> = new.iter().map(|event| (&event.event_id, *event)).collect();
        let new: Vec<_> = new
            .into_values()
            .map(|event| (Fields::of(event), event))
            .collect();
        let mut all = Vec::new();
        for (place, active) in rules.iter().enumerate() {
            let windows = changed_groups(&active.rule, &new);
            if windows.is_empty() {
                continue;
            }
            let counted_after = self.counted_after(active).await?;
            for (window, groups) in windows {
                let is_every_event_counted =
                    window.start > counted_after && self.has_counts(&window);
                all.extend(groups.into_iter().map(|(group, counts)| NewEvents {
                    place,
                    key: key_of(active, &window, &group),
                    at_least: active.rule.at_least(),
                    window: window.clone(),
                    group,
                    counts,
                    is_every_event_counted,
                }));
            }
        }
        let mut to_read: BTreeMap<_, Groups> = BTreeMap::new();
        for some in all.chunks(AT_THE_SAME_TIME) {
            let looks = try_join_all(some.iter().map(|events| self.must_look(events))).await?;
            for (events, _) in some.iter().zip(looks).filter(|(_, must_look)| *must_look) {
                let groups = to_read.entry((events.place, events.window.clone()));
                let groups = groups.or_default();
                groups.insert(events.group.clone(), events.key.clone());
            }
        }
        Ok(to_read)
    }

    /// From then on, no new event of these groups makes anybody read them again.
    pub async fn note_that_all_know(
        &self,
        groups: Vec<(&KvKey, &TimeWindow)>,
    ) -> Result<(), InterfaceError> {
        let one_report = GroupCounts {
            reports: 1,
            ..GroupCounts::default()
        };
        for (key, window) in groups {
            self.add(key, one_report, window).await?;
        }
        Ok(())
    }

    async fn must_look(&self, events: &NewEvents) -> Result<bool, InterfaceError> {
        let counts = self.add(&events.key, events.counts, &events.window).await?;
        let facts = LookFacts {
            at_least: events.at_least,
            counting: counts.counting,
            completing: counts.completing,
            is_every_event_counted: events.is_every_event_counted,
            is_reported: counts.reports > 0,
        };
        let decision = self.detector.look_check.ask(&facts).await;
        Ok(match decision {
            Ok(decision) => decision == LookDecision::Look,
            Err(error) => {
                tracing::error!(%error, "alarm: nothing says whether a group has to be read, so it is");
                true
            }
        })
    }

    async fn add(
        &self,
        key: &KvKey,
        more: GroupCounts,
        window: &TimeWindow,
    ) -> Result<GroupCounts, InterfaceError> {
        let now = unix_ms(&self.detector.clock.now());
        let keep_until = to_time(unix_ms(&window.end).max(now) + COUNTS_ARE_KEPT_MS)?;
        self.detector.counts.add(key, more, &keep_until).await
    }

    fn has_counts(&self, window: &TimeWindow) -> bool {
        unix_ms(&self.detector.clock.now()) < unix_ms(&window.end) + COUNTS_ARE_THERE_MS
    }

    /// No detector counted for the rule before somebody read it for the first time. All events that such a detector had are
    /// in the table by now, so none of them is newer than the newest one there.
    async fn counted_after(&self, active: &ActiveRule) -> Result<Timestamp, InterfaceError> {
        let kv = &*self.detector.rules.kv;
        let key = counted_after_key(active);
        if let Some(time) = find_record(kv, &key).await? {
            return Ok(time);
        }
        let now = self.detector.clock.now();
        let events = &self.detector.events;
        let newest = events
            .newest_since(&active.rule.source_id, &now, self.trace_id)
            .await?;
        let time = newest.map_or(now.clone(), |newest| newest.max(now));
        let value = serde_json::to_string(&time).expect("a time is valid JSON");
        match kv.put_if_absent(&key, &value, None).await {
            Ok(_) => Ok(time),
            Err(error) if error.kind == ErrorKind::Conflict => {
                let known = find_record(kv, &key).await?;
                known.ok_or(error)
            }
            Err(error) => Err(error),
        }
    }
}

fn counted_after_key(active: &ActiveRule) -> KvKey {
    KvKey {
        partition: COUNTED_AFTER.into(),
        sort: active.name(),
    }
}

/// The values of a group can be long and private, so the key has only their digest.
fn key_of(active: &ActiveRule, window: &TimeWindow, group: &Group) -> KvKey {
    let group = (active.name(), &window.start, group);
    let group = serde_json::to_vec(&group).expect("text is valid JSON");
    KvKey {
        partition: format!("group_counts/{}", sha256(&group).as_str()),
        sort: "counts".into(),
    }
}

/// As if a detector had read all rules at this time, and none before.
#[cfg(feature = "testing")]
pub async fn rules_were_first_read_at(
    rules: &crate::RuleBook,
    time: &Timestamp,
) -> Result<(), InterfaceError> {
    let value = serde_json::to_string(time).expect("a time is valid JSON");
    for active in rules.active().await? {
        let key = counted_after_key(&active);
        rules.kv.put_if_absent(&key, &value, None).await?;
    }
    Ok(())
}

fn to_time(unix_ms: u64) -> Result<Timestamp, InterfaceError> {
    let time = i64::try_from(unix_ms).unwrap_or(i64::MAX);
    Timestamp::from_unix_ms(time).map_err(|error| {
        InterfaceError::new(
            ErrorKind::Permanent,
            format!("a window without an end: {error}"),
        )
    })
}
