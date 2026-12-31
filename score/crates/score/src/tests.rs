//! Runs the finished program, with everything outside in memory.

mod judging;
mod reviewing;

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use decision_programs::{ProgramClient, built_programs};
use serde::de::DeserializeOwned;
use serde_json::json;
use siem_contracts::decisions::{ScoringCall, ScoringReply, Services};
use siem_contracts::identity::sha256;
use siem_contracts::interfaces::{Disposition, Handler, Kv, Message, Queue};
use siem_contracts::testing::{
    Chaos, Coverage, FaultTiming, Faults, Faulty, ManualClock, MemoryKv, MemoryQueue, test_editor,
};
use siem_contracts::{
    CaseChange, CaseHistory, CaseRequest, EntityTypeScope, ErrorKind, GroupReview, Severity,
    Signal, StageStat, Timestamp, kv_keys,
};

use crate::case::CaseNumber;
use crate::group::{GroupId, LiveGroup, SevereSignal};
use crate::group_store::GroupStore;
use crate::grouping::{reset_grouping, save_grouping};
use crate::score_services::{Incoming, ScoreServices};
use crate::{INVESTIGATE_AT, Scorer};

const NOW: &str = "2026-01-15T12:00:00.000Z";

struct World {
    clock: Arc<ManualClock>,
    kv: Arc<MemoryKv>,
    signals: Arc<MemoryQueue>,
    reviews: Arc<MemoryQueue>,
    case_history: Arc<MemoryQueue>,
    case_requests: Arc<MemoryQueue>,
    stats: Arc<MemoryQueue>,
    escalations: Arc<MemoryQueue>,
}

impl World {
    fn new() -> Self {
        let clock = Arc::new(ManualClock::starting_at(&NOW.parse().unwrap()));
        let queue = Arc::<MemoryQueue>::default;
        Self {
            kv: Arc::new(MemoryKv::new(clock.clone())),
            signals: queue(),
            reviews: queue(),
            case_history: queue(),
            case_requests: queue(),
            stats: queue(),
            escalations: queue(),
            clock,
        }
    }

    fn scorer(&self, chaos: &Arc<Chaos>) -> Scorer {
        fn disturbed<T>(inner: &Arc<T>, chaos: &Arc<Chaos>, name: &str) -> Arc<Faulty<T>> {
            let faults = Faults::random(chaos.clone(), name);
            Arc::new(Faulty::with_faults(inner.clone(), faults))
        }
        Scorer {
            kv: disturbed(&self.kv, chaos, "kv"),
            reviews: disturbed(&self.reviews, chaos, "reviews"),
            case_history: disturbed(&self.case_history, chaos, "case_history"),
            case_requests: disturbed(&self.case_requests, chaos, "case_requests"),
            stats: disturbed(&self.stats, chaos, "stats"),
            clock: self.clock.clone(),
            program: Arc::new(ProgramClient::of_stage(
                &built_programs(),
                Duration::from_secs(20),
            )),
            investigate_at: INVESTIGATE_AT,
        }
    }

    async fn send(&self, signal: &Signal) {
        let body = serde_json::to_string(signal).unwrap();
        self.signals.send(&body).await.unwrap();
    }

    /// Delivers everything that waits, without any trouble.
    async fn score_all(&self) {
        let scorer = self.scorer(&Arc::new(Chaos::new(0, 0, Coverage::default())));
        while self.signals.waiting() > 0 {
            self.signals.deliver(&scorer, 5).await.unwrap();
        }
        assert!(self.signals.dead_letters().is_empty());
    }

    async fn score(&self, signals: &[Signal]) {
        for signal in signals {
            self.send(signal).await;
        }
        self.score_all().await;
    }

    async fn group(&self, entity: &str) -> LiveGroup {
        self.group_from(entity, "2026-01-15T00:00:00.000Z").await
    }

    async fn group_from(&self, entity: &str, window_start: &str) -> LiveGroup {
        let group = group_id(entity, window_start);
        GroupStore(&*self.kv).look(&group).await.unwrap().live
    }

    async fn root(&self, entity: &str) -> Option<CaseNumber> {
        let mut root = self.group(entity).await.case?.number;
        while let Some(parent) = GroupStore(&*self.kv).parent(root).await.unwrap() {
            assert!(
                parent < root,
                "an older case is never merged into a newer one"
            );
            root = parent;
        }
        Some(root)
    }

    async fn limit_groups(&self, keep_severe: u32, keep_newest: u32) {
        let setting = json!({
            "schema_version": 1, "scope": { "kind": "global" }, "window_hours": 24,
            "keep_severe": keep_severe, "keep_newest": keep_newest,
        });
        let key = kv_keys::grouping(&EntityTypeScope::Global);
        let kv = &self.kv;
        kv.put_if_absent(&key, &setting.to_string(), None)
            .await
            .unwrap();
    }
}

fn group_id(entity: &str, window_start: &str) -> GroupId {
    let (entity_type, value) = entity.split_once(' ').unwrap();
    GroupId {
        entity_type: entity_type.parse().unwrap(),
        entity_value: value.parse().unwrap(),
        window_start: window_start.parse().unwrap(),
    }
}

/// An entity is a type and a value, such as `user alice`.
fn signal(number: u64, severity: &str, entities: &[&str]) -> Signal {
    let digest = sha256(&number.to_le_bytes());
    let entities = entities.iter().map(|entity| {
        let (entity_type, value) = entity.split_once(' ').unwrap();
        json!({ "type": entity_type, "value": value })
    });
    let signal = json!({
        "schema_version": 1,
        "trace_id": &digest.as_str()[..32],
        "signal_id": digest,
        "rule_id": "rule",
        "rule_version": 1,
        "window": { "start": "2026-01-15T11:00:00.000Z", "end": "2026-01-15T12:00:00.000Z" },
        "event_ids": [digest],
        "source_id": "syslog",
        "entities": entities.collect::<Vec<_>>(),
        "severity": severity,
        "mandatory_alert": false,
        "event_time": "2026-01-15T11:30:00.000Z",
        "is_replay": false,
    });
    serde_json::from_value(signal).unwrap()
}

/// Takes everything out of a queue.
async fn sent<T: DeserializeOwned>(queue: &MemoryQueue) -> Vec<T> {
    let heard = Heard::default();
    while queue.waiting() > 0 {
        queue.deliver(&heard, 100).await.unwrap();
    }
    let bodies = heard.0.into_inner().unwrap();
    bodies
        .iter()
        .map(|body| serde_json::from_str(body).unwrap())
        .collect()
}

#[derive(Default)]
struct Heard(Mutex<Vec<String>>);

#[async_trait]
impl Handler for Heard {
    async fn handle(&self, messages: &[Message]) -> Disposition {
        let bodies = messages.iter().map(|message| message.body.clone());
        self.0.lock().unwrap().extend(bodies);
        let succeeded = messages.iter().map(|message| message.message_id.clone());
        Disposition {
            succeeded: succeeded.collect(),
            ..Disposition::default()
        }
    }
}

#[tokio::test]
async fn one_incident_with_three_shared_entities_opens_one_case() {
    let world = World::new();
    let shared = ["hostname web-1", "ip 203.0.113.9", "user alice"];
    let signals = [1, 2, 3].map(|number| signal(number, "high", &shared));
    world.score(&signals).await;

    let requests: Vec<CaseRequest> = sent(&world.case_requests).await;
    let root = world.root("user alice").await.unwrap();
    for entity in shared {
        assert_eq!(world.root(entity).await, Some(root), "{entity}");
    }
    let last = requests.last().unwrap();
    assert_eq!(last.case_id, root.id());
    assert_eq!(last.signal_ids.len(), 3);

    let history: Vec<CaseHistory> = sent(&world.case_history).await;
    let of = |change| history.iter().filter(move |row| row.change == change);
    assert_eq!(of(CaseChange::Opened).count(), 3);
    let merged: BTreeSet<_> = of(CaseChange::Merged)
        .map(|row| row.case_id.as_str())
        .collect();
    assert_eq!(merged.len(), 2);
}

#[tokio::test]
async fn weak_signals_are_visible_as_not_reviewed() {
    let world = World::new();
    let signals: Vec<Signal> = (0..30)
        .map(|number| signal(number, "low", &["user alice"]))
        .collect();
    world.score(&signals).await;
    assert_eq!(world.root("user alice").await, None);
    assert_eq!(world.case_requests.waiting(), 0);
    let reviews: Vec<GroupReview> = sent(&world.reviews).await;
    assert_eq!(reviews.len(), 30);
    assert_eq!(u64::from(reviews.last().unwrap().math_score), 20);
}

#[tokio::test]
async fn a_full_group_counts_exactly_and_keeps_its_most_severe_signals() {
    let world = World::new();
    world.limit_groups(3, 2).await;
    let severities = ["medium", "low", "critical", "informational", "high"];
    let signals: Vec<Signal> = (0..40)
        .map(|number| signal(number, severities[number as usize % 5], &["user alice"]))
        .collect();
    world.score(&signals).await;
    // The group remembers only five of them when they come again.
    world.score(&signals).await;
    let group = world.group("user alice").await;
    let counts = group.counts;
    assert_eq!(
        [
            counts.informational,
            counts.low,
            counts.medium,
            counts.high,
            counts.critical
        ],
        [8; 5]
    );
    assert_eq!((group.severe.len(), group.recent.len()), (3, 2));
    let severe = group.severe.iter();
    assert!(
        severe
            .into_iter()
            .all(|severe| severe.severity.to_string() == "critical")
    );
}

#[tokio::test]
async fn a_case_has_the_signals_that_came_before_it_was_opened() {
    let world = World::new();
    world.limit_groups(1, 1).await;
    let mut signals: Vec<Signal> = (0..10)
        .map(|number| signal(number, "low", &["user alice", "ip 203.0.113.9"]))
        .collect();
    signals.push(signal(10, "critical", &["user alice"]));
    world.score(&signals).await;
    let case = world.group("user alice").await.case.unwrap().number.id();
    let history: Vec<CaseHistory> = sent(&world.case_history).await;
    let in_case = history.iter().filter(|row| row.case_id == case);
    let in_case: BTreeSet<_> = in_case.flat_map(|row| &row.signal_ids).collect();
    assert_eq!(
        in_case,
        signals.iter().map(|signal| &signal.signal_id).collect()
    );
    assert_eq!(world.root("ip 203.0.113.9").await, None);
}

#[tokio::test]
async fn groups_without_a_common_signal_stay_apart() {
    let world = World::new();
    world
        .score(&[
            signal(1, "critical", &["user alice", "ip 203.0.113.1"]),
            signal(2, "critical", &["user bob", "ip 203.0.113.2"]),
        ])
        .await;
    assert_ne!(world.root("user alice").await, world.root("user bob").await);
    // One signal later they belong together.
    world
        .score(&[signal(3, "low", &["user alice", "user bob"])])
        .await;
    let root = world.root("user alice").await;
    for entity in ["user bob", "ip 203.0.113.1", "ip 203.0.113.2"] {
        assert_eq!(world.root(entity).await, root);
    }
}

#[tokio::test]
async fn a_signal_belongs_to_the_window_of_its_event() {
    let world = World::new();
    let mut signals = [1, 2].map(|number| signal(number, "low", &["user alice"]));
    signals[0].event_time = Timestamp::try_from("2026-01-14T23:59:59.999Z").unwrap();
    signals[1].event_time = Timestamp::try_from("2026-01-15T00:00:00.000Z").unwrap();
    world.score(&signals).await;
    for start in ["2026-01-14T00:00:00.000Z", "2026-01-15T00:00:00.000Z"] {
        assert_eq!(world.group_from("user alice", start).await.counts.low, 1);
    }
}

#[tokio::test]
async fn a_common_entity_needs_more_signals_and_links_nothing_until_then() {
    let world = World::new();
    let gateway = "ip 203.0.113.1";
    let key = kv_keys::common_entity(&"ip".parse().unwrap(), "203.0.113.1");
    world.kv.put_if_absent(&key, "{}", None).await.unwrap();
    world
        .score(&[
            signal(1, "high", &["user alice", gateway]),
            signal(2, "medium", &["user bob", gateway]),
        ])
        .await;
    assert!(world.root("user alice").await.is_some());
    assert_eq!(world.root(gateway).await, None);
    let reviews: Vec<GroupReview> = sent(&world.reviews).await;
    let of_gateway = reviews.iter().filter(|review| *review.entity_type == *"ip");
    let scores: Vec<u64> = of_gateway.map(|review| review.math_score.into()).collect();
    assert_eq!(scores, [25, 35]);
}

#[tokio::test]
async fn a_type_can_have_a_window_of_its_own() {
    let world = World::new();
    let setting = json!({
        "schema_version": 1, "scope": { "kind": "entity_type", "entity_type": "ip" },
        "window_hours": 1, "keep_severe": 5, "keep_newest": 5,
    });
    let setting = serde_json::from_value(setting).unwrap();
    let editor = || test_editor(&*world.kv, &*world.clock);
    save_grouping(&editor(), &setting).await.unwrap();
    let store = GroupStore(&*world.kv);
    let starts = async |number| {
        let signal = signal(number, "low", &["ip 203.0.113.1", "user alice"]);
        let groups = store.groups_of_new(&signal).await.unwrap();
        groups
            .into_iter()
            .map(|it| it.window_start.to_string())
            .collect::<Vec<_>>()
    };
    let day = "2026-01-15T00:00:00.000Z";
    let own = starts(1).await;
    assert_ne!(own[0], day);
    assert_eq!(own[1], day);
    reset_grouping(&editor(), &setting.scope).await.unwrap();
    assert_eq!(starts(2).await, [day, day]);
    assert_eq!(starts(1).await, own, "a signal stays in its groups");
}

#[tokio::test]
async fn a_signal_without_entities_is_finished() {
    let world = World::new();
    world.score(&[signal(1, "high", &[])]).await;
    assert_eq!(sent::<StageStat>(&world.stats).await.len(), 1);
}

#[tokio::test]
async fn a_message_that_nobody_can_read_goes_to_a_person() {
    let world = World::new();
    world.signals.send("{}").await.unwrap();
    let scorer = world.scorer(&Arc::new(Chaos::new(0, 0, Coverage::default())));
    world.signals.deliver(&scorer, 1).await.unwrap();
    assert_eq!(world.signals.dead_letters().len(), 1);
}

#[tokio::test]
async fn a_failed_step_is_repeated_until_everybody_knows() {
    for place in ["reviews", "case_history", "case_requests", "stats"] {
        for timing in [FaultTiming::Before, FaultTiming::After] {
            let world = World::new();
            let queue = match place {
                "reviews" => &world.reviews,
                "case_history" => &world.case_history,
                "case_requests" => &world.case_requests,
                _ => &world.stats,
            };
            let faults = &queue.faults;
            faults.fail_next("queue.send", ErrorKind::Retryable, timing);
            world
                .score(&[
                    signal(1, "low", &["user alice"]),
                    signal(2, "critical", &["user bob"]),
                ])
                .await;
            let reviews: Vec<GroupReview> = sent(&world.reviews).await;
            assert!(!reviews.is_empty(), "{place} {timing:?}");
            assert!(world.case_requests.waiting() > 0, "{place} {timing:?}");
            let history: Vec<CaseHistory> = sent(&world.case_history).await;
            for change in [CaseChange::Opened, CaseChange::SignalsAdded] {
                assert!(
                    history.iter().any(|row| row.change == change),
                    "{place} {timing:?}"
                );
            }
            let stats: Vec<StageStat> = sent(&world.stats).await;
            let ids: BTreeSet<_> = stats.iter().map(|stat| stat.stat_id.as_str()).collect();
            assert_eq!(ids.len(), 2, "{place} {timing:?}");
        }
    }
}

/// Otherwise a case that is opened later would miss the signal.
#[tokio::test]
async fn a_member_that_could_not_be_listed_is_not_confirmed() {
    let world = World::new();
    let scorer = world.scorer(&Arc::new(Chaos::new(0, 0, Coverage::default())));
    let body = serde_json::to_string(&signal(1, "low", &["user alice"])).unwrap();
    let messages = [Message {
        message_id: "message".into(),
        body,
        attempt: 1,
    }];
    let mut services = ScoreServices::new(&scorer, &messages, Incoming::Signals);
    services.answer(ScoringCall::Load { message: 0 }).await;
    let faults = &world.kv.faults;
    faults.fail_next(
        "kv.put_if_absent",
        ErrorKind::Retryable,
        FaultTiming::Before,
    );
    let join = ScoringCall::Join { group: 0 };
    assert_eq!(services.answer(join.clone()).await, ScoringReply::NotDone);
    assert_eq!(services.answer(join).await, ScoringReply::Done);
}

/// Otherwise a signal that the group forgets would not be listed, and would count again.
#[tokio::test]
async fn new_limits_do_not_reach_a_signal_that_is_being_added() {
    let world = World::new();
    let group = group_id("user alice", "2026-01-15T00:00:00.000Z");
    let store = GroupStore(&*world.kv);
    // Their scorers have counted them, but not listed them yet.
    let known = [1, 2, 3].map(|number| signal(number, "low", &[]).signal_id);
    let limits = store.limits(&group).await.unwrap();
    let mut live = LiveGroup::default();
    for signal_id in known.clone() {
        let severity = Severity::Low;
        live.add(
            SevereSignal {
                signal_id,
                severity,
            },
            0,
            limits,
        );
    }
    let nothing = store.look(&group).await.unwrap();
    store.replace(&group, &nothing, &live).await.unwrap();

    let scorer = world.scorer(&Arc::new(Chaos::new(0, 0, Coverage::default())));
    let body = serde_json::to_string(&signal(4, "low", &["user alice"])).unwrap();
    let messages = [Message {
        message_id: "message".into(),
        body,
        attempt: 1,
    }];
    let mut services = ScoreServices::new(&scorer, &messages, Incoming::Signals);
    services.answer(ScoringCall::Load { message: 0 }).await;
    let seen = services.answer(ScoringCall::Look { group: 0 }).await;
    let ScoringReply::Group { counts, .. } = seen else {
        panic!("the group is there");
    };
    let keep = services.answer(ScoringCall::Keep { group: 0 }).await;
    assert_eq!(keep, ScoringReply::Done);
    world.limit_groups(1, 1).await;
    let add = ScoringCall::Add {
        group: 0,
        counts,
        place: 0,
        opens_case: false,
    };
    assert_eq!(services.answer(add).await, ScoringReply::Done);

    let live = store.look(&group).await.unwrap().live;
    for signal_id in &known {
        let is_listed = store.is_member(&group, signal_id).await.unwrap();
        assert!(live.remembers(signal_id) || is_listed);
    }
}

#[tokio::test]
async fn a_case_keeps_its_first_parent() {
    let world = World::new();
    let store = GroupStore(&*world.kv);
    let [oldest, older, case] = [1, 2, 3].map(CaseNumber);
    assert_eq!(store.merge(case, older).await.unwrap(), older);
    assert_eq!(store.merge(case, oldest).await.unwrap(), older);
    assert_eq!(store.parent(case).await.unwrap(), Some(older));
}

#[tokio::test]
async fn all_members_are_found_however_many_there_are() {
    let world = World::new();
    let store = GroupStore(&*world.kv);
    let group = group_id("user alice", "2026-01-15T00:00:00.000Z");
    for number in 0..2_500_u64 {
        let signal_id = sha256(&number.to_le_bytes());
        store.add_member(&group, &signal_id).await.unwrap();
    }
    let members: BTreeSet<_> = store.members(&group).await.unwrap().into_iter().collect();
    assert_eq!(members.len(), 2_500);
}

/// Several scorers get the same signals again and again, and any call can fail, crash or take long.
#[tokio::test]
async fn many_scorers_agree_whatever_goes_wrong() {
    for seed in 0..150 {
        many_scorers_agree(seed).await;
    }
}

async fn many_scorers_agree(seed: u64) {
    let mut random = fastrand::Rng::with_seed(seed);
    let world = World::new();
    world.limit_groups(random.u32(0..3), random.u32(0..3)).await;
    let names: Vec<String> = (0..random.usize(2..7))
        .map(|name| format!("user {name}"))
        .collect();
    let signals: Vec<Signal> = (0..random.u64(1..25))
        .map(|number| {
            let mut entities: Vec<&str> = names.iter().map(String::as_str).collect();
            random.shuffle(&mut entities);
            entities.truncate(random.usize(0..4));
            let severity = random.choice(["low", "medium", "medium", "high"]).unwrap();
            signal(number, severity, &entities)
        })
        .collect();
    for signal in &signals {
        world.send(signal).await;
    }
    for _ in 0..30 {
        world.clock.advance_ms(random.i64(0..3));
        world.signals.shuffle(&mut random);
        world.signals.duplicate_one(&mut random);
        let chaos: [Arc<Chaos>; 4] =
            std::array::from_fn(|_| Arc::new(Chaos::new(random.u64(..), 12, Coverage::default())));
        let size = random.usize(1..5);
        let [a, b, c, d] = &chaos;
        tokio::join!(
            work(&world, a, size),
            work(&world, b, size),
            work(&world, c, size),
            work(&world, d, size)
        );
    }
    world.signals.resend_dead_letters();
    world.score_all().await;
    check(&world, &names, &signals, seed).await;
}

async fn work(world: &World, chaos: &Arc<Chaos>, size: usize) {
    let scorer = world.scorer(chaos);
    tokio::select! {
        biased;
        () = chaos.crashed() => {}
        _ = world.signals.deliver(&scorer, size) => {}
    }
}

/// Works out by itself which groups there are, and which of them belong together.
async fn check(world: &World, names: &[String], signals: &[Signal], seed: u64) {
    let of = |name: &str| {
        let (_, value) = name.split_once(' ').unwrap();
        let has = |signal: &&Signal| signal.entities.iter().any(|entity| *entity.value == value);
        signals.iter().filter(has).collect::<Vec<&Signal>>()
    };
    let history: Vec<CaseHistory> = sent(&world.case_history).await;
    let mut in_case: BTreeMap<String, BTreeSet<&str>> = BTreeMap::new();
    for row in &history {
        let ids = row.signal_ids.iter().map(|id| id.as_str());
        in_case
            .entry(row.case_id.to_string())
            .or_default()
            .extend(ids);
    }
    for name in names {
        let own = of(name);
        let group = world.group(name).await;
        let count = |severity: &str| {
            let equal = |signal: &&&Signal| signal.severity.to_string() == severity;
            own.iter().filter(equal).count() as u64
        };
        let counts = group.counts;
        assert_eq!(
            [counts.low, counts.medium, counts.high],
            ["low", "medium", "high"].map(count),
            "seed {seed}, {name}"
        );
        let points = [
            (count("low"), 4, 5),
            (count("medium"), 3, 20),
            (count("high"), 2, 50),
        ];
        let score: u64 = points
            .iter()
            .map(|(count, most, each)| count.min(most) * each)
            .sum();
        assert_eq!(
            group.case.is_some(),
            score >= u64::from(INVESTIGATE_AT),
            "seed {seed}, {name}"
        );
        if let Some(case) = group.case {
            assert!(case.is_settled, "seed {seed}, {name}");
            let ids = own.iter().map(|signal| signal.signal_id.as_str()).collect();
            assert_eq!(
                in_case[case.number.id().as_str()],
                ids,
                "seed {seed}, {name}"
            );
        }
    }
    let mut together: BTreeMap<&str, usize> = BTreeMap::new();
    for (place, name) in names.iter().enumerate() {
        if world.group(name).await.case.is_some() {
            together.insert(name, place);
        }
    }
    for _ in names {
        for signal in signals {
            let shared: Vec<&str> = together
                .keys()
                .copied()
                .filter(|name| of(name).iter().any(|own| own.signal_id == signal.signal_id))
                .collect();
            if let Some(least) = shared.iter().map(|name| together[name]).min() {
                together.extend(shared.into_iter().map(|name| (name, least)));
            }
        }
    }
    for (a, part_a) in &together {
        for (b, part_b) in &together {
            let is_one = world.root(a).await == world.root(b).await;
            assert_eq!(is_one, part_a == part_b, "seed {seed}, {a} and {b}");
        }
    }
}
