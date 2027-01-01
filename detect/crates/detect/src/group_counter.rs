use std::collections::HashMap;

use futures::future::try_join_all;
use siem_contracts::decisions::{LookDecision, LookFacts};
use siem_contracts::identity::sha256;
use siem_contracts::interfaces::{GroupCounts, KvKey};
use siem_contracts::{ErrorKind, Event, InterfaceError, TimeWindow, Timestamp};

use crate::Detector;
use crate::candidates::{NewInGroup, changed_groups};
use crate::fields::Fields;
use crate::findings::unix_ms;
use crate::group_notes::GroupNotes;
use crate::rule::Group;
use crate::rule_book::ActiveRule;
use crate::seen_event::{SeenEvent, newest_of_each};

/// Logs of a stream are at most 7 days late, unless a person allows more.
const GROUPS_ARE_KEPT_MS: u64 = 10 * 24 * 60 * 60 * 1000;
const AT_THE_SAME_TIME: usize = 32;

/// By the place of the rule, by window and by group.
pub(crate) type GroupPlace = (usize, TimeWindow, Group);

/// All that is known of a group that can have a match that nobody knows yet.
#[derive(Clone)]
pub(crate) struct ReadGroup {
    /// Where its running counts are.
    pub counts: KvKey,
    pub events: Vec<SeenEvent>,
}

/// Writes down the new events of each group, counts them, and reads the groups that can have a match that nobody knows yet.
///
/// The proof in `core/detection_seam` needs this order: the rules were read before, a note comes before its count, and
/// the group is read after that. So whoever counts last finds the notes of all others.
pub(crate) struct GroupCounter<'a>(pub &'a Detector);

/// Of one group.
struct NewEvents {
    place: GroupPlace,
    at_least: u32,
    key: KvKey,
    new: NewInGroup,
}

impl GroupCounter<'_> {
    pub async fn read_groups(
        &self,
        rules: &[ActiveRule],
        new: &[&Event],
    ) -> Result<HashMap<GroupPlace, ReadGroup>, InterfaceError> {
        let new = newest_of_each(new.iter().copied());
        let new: Vec<_> = new
            .iter()
            .map(|event| (Fields::of(event), *event))
            .collect();
        let mut all = Vec::new();
        for (place, active) in rules.iter().enumerate() {
            for (window, groups) in changed_groups(&active.rule, &new) {
                all.extend(groups.into_iter().map(|(group, new)| NewEvents {
                    key: key_of(active, &window, &group),
                    at_least: active.rule.at_least(),
                    place: (place, window.clone(), group),
                    new,
                }));
            }
        }
        let mut read = HashMap::new();
        for some in all.chunks(AT_THE_SAME_TIME) {
            let groups = try_join_all(some.iter().map(|group| self.read_if_needed(group))).await?;
            let places = some.iter().map(|group| group.place.clone());
            read.extend(
                places
                    .zip(groups)
                    .filter_map(|(place, group)| Some((place, group?))),
            );
        }
        Ok(read)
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
            let keep_until = self.keep_until(window)?;
            self.0.counts.add(key, one_report, &keep_until).await?;
            self.0.known_groups.add(key);
        }
        Ok(())
    }

    async fn read_if_needed(&self, group: &NewEvents) -> Result<Option<ReadGroup>, InterfaceError> {
        if self.0.known_groups.has(&group.key) {
            return Ok(None);
        }
        let notes = GroupNotes(&*self.0.notes);
        let (_, window, _) = &group.place;
        let keep_until = self.keep_until(window)?;
        let partition = &group.key.partition;
        notes
            .write(partition, &group.new.events, &keep_until)
            .await?;
        let counts = self.0.counts.add(&group.key, group.new.counts, &keep_until);
        let counts = counts.await?;
        if counts.reports > 0 {
            self.0.known_groups.add(&group.key);
        }
        if !self.must_look(group.at_least, counts).await {
            return Ok(None);
        }
        Ok(Some(ReadGroup {
            counts: group.key.clone(),
            events: notes.read(partition).await?,
        }))
    }

    async fn must_look(&self, at_least: u32, counts: GroupCounts) -> bool {
        let facts = LookFacts {
            at_least,
            counting: counts.counting,
            completing: counts.completing,
            is_reported: counts.reports > 0,
        };
        match self.0.look_check.ask(&facts).await {
            Ok(decision) => decision == LookDecision::Look,
            Err(error) => {
                tracing::error!(%error, "alarm: nothing says whether a group has to be read, so it is");
                true
            }
        }
    }

    fn keep_until(&self, window: &TimeWindow) -> Result<Timestamp, InterfaceError> {
        let now = unix_ms(&self.0.clock.now());
        let time = unix_ms(&window.end).max(now) + GROUPS_ARE_KEPT_MS;
        Timestamp::from_unix_ms(i64::try_from(time).unwrap_or(i64::MAX)).map_err(|error| {
            let message = format!("a window without an end: {error}");
            InterfaceError::new(ErrorKind::Permanent, message)
        })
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
