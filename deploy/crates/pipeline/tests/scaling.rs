//! How the number of copies follows the work. The queues and the fleet are made up, and the decision is the real program.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use budget::{CostRecorder, SpendingLimit, save_spending_limit};
use decision_programs::{ProgramClient, built_programs};
use pipeline::{Job, LOOK_INTERVAL, PROGRAM_TIME_LIMIT, Queues, Scaler, ScalerSeams};
use serde_json::json;
use siem_contracts::interfaces::{AmountOfWork, Clock, Copies, Fleet, Kv, KvKey, Work};
use siem_contracts::table_parts::{FIRST_PART, open_parts};
use siem_contracts::testing::{ManualClock, MemoryKv, MemoryQueue, test_editor};
use siem_contracts::waiting_list::WaitingList;
use siem_contracts::{CostLogEntry, ErrorKind, InterfaceError, Result, Stage};

const LOOKS_IN_A_MINUTE: usize = 4;

#[derive(Default)]
struct MadeUpWork {
    waiting: AtomicU64,
    in_work: AtomicU64,
}

#[async_trait]
impl Work for MadeUpWork {
    async fn amount(&self) -> Result<AmountOfWork> {
        Ok(AmountOfWork {
            waiting: self.waiting.load(Relaxed),
            in_work: self.in_work.load(Relaxed),
        })
    }
}

/// A new copy runs only after [`MadeUpFleet::start_all`].
#[derive(Default)]
struct MadeUpFleet(Mutex<BTreeMap<String, Copies>>);

impl MadeUpFleet {
    fn start_all(&self) {
        for copies in self.0.lock().unwrap().values_mut() {
            copies.running = copies.wanted;
        }
    }
}

#[async_trait]
impl Fleet for MadeUpFleet {
    async fn copies(&self, program: &str) -> Result<Copies> {
        let found = self.0.lock().unwrap().get(program).copied();
        found.ok_or_else(|| InterfaceError::new(ErrorKind::Permanent, "no such program"))
    }

    async fn want(&self, program: &str, copies: u64) -> Result<()> {
        self.0.lock().unwrap().get_mut(program).unwrap().wanted = copies;
        Ok(())
    }
}

struct World {
    clock: Arc<ManualClock>,
    kv: Arc<MemoryKv>,
    fleet: Arc<MadeUpFleet>,
    queues: Queues<Arc<MadeUpWork>>,
    costs: Arc<MemoryQueue>,
    scaler: Scaler,
}

impl World {
    fn new() -> Self {
        let start = "2026-01-15T10:00:00.000Z".parse().unwrap();
        let clock = Arc::new(ManualClock::starting_at(&start));
        let kv = Arc::new(MemoryKv::new(clock.clone()));
        let queues = Queues::new(|_| Arc::new(MadeUpWork::default()));
        let fleet = MadeUpFleet::default();
        for program in ["collect", "store", "think"] {
            let none = Copies {
                wanted: 0,
                running: 0,
            };
            fleet.0.lock().unwrap().insert(program.to_owned(), none);
        }
        let fleet = Arc::new(fleet);
        let programs = json!({
            "broken": { "stages": ["scorer"], "jobs": [], "most": 9, "budget": "score", "microusd_per_hour": 1 },
            "collect": {
                "stages": ["batcher", "record-marker"], "jobs": [], "most": 100, "budget": "ingest",
                "microusd_per_hour": 0,
            },
            "store": {
                "stages": ["event-committer"], "jobs": [], "most": 100, "budget": "store",
                "microusd_per_hour": 60_000,
            },
            "think": {
                "stages": [], "jobs": ["investigate", "tidy-tables"], "most": 1, "budget": "investigate",
                "microusd_per_hour": 0,
            },
        });
        let decision = ProgramClient::of_decision(&built_programs(), PROGRAM_TIME_LIMIT);
        let limit = ProgramClient::of_decision(&built_programs(), PROGRAM_TIME_LIMIT);
        let costs = Arc::new(MemoryQueue::default());
        let seams = ScalerSeams {
            limit: SpendingLimit {
                kv: kv.clone(),
                clock: clock.clone(),
                program: Arc::new(limit),
            },
            budget: Arc::new(CostRecorder {
                costs: costs.clone(),
                clock: clock.clone(),
            }),
            kv: kv.clone(),
            clock: clock.clone(),
            fleet: fleet.clone(),
            decision: Arc::new(decision),
        };
        let work = queues.map(|_, queue| queue.clone() as Arc<dyn Work>);
        let scaler = Scaler::new(serde_json::from_value(programs).unwrap(), &work, seams);
        Self {
            clock,
            kv,
            fleet,
            queues,
            costs,
            scaler,
        }
    }

    /// Looks again after the usual time, and returns how many copies are wanted then. They start before the next look.
    async fn look(&mut self, program: &str) -> u64 {
        let wanted = self.look_while_nothing_starts(program).await;
        self.fleet.start_all();
        wanted
    }

    async fn look_while_nothing_starts(&mut self, program: &str) -> u64 {
        let interval = i64::try_from(LOOK_INTERVAL.as_millis()).unwrap();
        self.clock.advance_ms(interval);
        self.scaler.look().await;
        self.fleet.copies(program).await.unwrap().wanted
    }

    async fn reach_the_spending_limit(&self) {
        let setting = json!({ "schema_version": 1, "enabled": true, "daily_limit_microusd": 5 });
        let setting = serde_json::from_value(setting).unwrap();
        let editor = test_editor(&*self.kv, &*self.clock);
        save_spending_limit(&editor, &setting).await.unwrap();
        let spent = json!({
            "scope": { "kind": "total" }, "day": 20_260_115, "today_microusd": 5, "this_month_microusd": 5,
            "alerted_today": 0, "alerted_this_month": 0,
        });
        let key = KvKey {
            partition: "spent".into(),
            sort: "total".into(),
        };
        self.kv
            .put_if_absent(&key, &spent.to_string(), None)
            .await
            .unwrap();
    }

    fn has(&self, waiting: u64, in_work: u64) {
        self.queues.accepted.waiting.store(waiting, Relaxed);
        self.queues.accepted.in_work.store(in_work, Relaxed);
    }
}

#[tokio::test]
async fn copies_follow_a_burst_up_and_down_again() {
    let mut world = World::new();
    assert_eq!(world.look("collect").await, 0);
    world.has(10_000, 0);
    for expected in [1, 2, 4, 8, 16, 32, 64, 100, 100] {
        assert_eq!(world.look("collect").await, expected);
    }

    world.has(0, 100);
    let mut last = 100;
    let mut looks = 0;
    while last > 1 {
        let copies = world.look("collect").await;
        assert!(copies <= last && copies >= last * 3 / 4);
        last = copies;
        looks += 1;
    }
    let minutes = looks / LOOKS_IN_A_MINUTE;
    assert!((10..30).contains(&minutes), "{minutes}");

    // The last one stays as long as it has work.
    for _ in 0..20 * LOOKS_IN_A_MINUTE {
        assert_eq!(world.look("collect").await, 1);
    }
    world.has(0, 0);
    assert_eq!(world.look("collect").await, 0);
}

#[tokio::test]
async fn nothing_grows_before_the_last_copies_have_started() {
    let mut world = World::new();
    world.has(10_000, 0);
    assert_eq!(world.look("collect").await, 1);
    for _ in 0..5 {
        assert_eq!(world.look_while_nothing_starts("collect").await, 2);
    }
    world.fleet.start_all();
    assert_eq!(world.look("collect").await, 4);
}

#[tokio::test]
async fn a_short_break_stops_nothing() {
    let mut world = World::new();
    world.has(8, 0);
    for _ in 0..4 {
        world.look("collect").await;
    }
    for _ in 0..50 {
        world.has(0, 0);
        for _ in 0..LOOKS_IN_A_MINUTE - 1 {
            assert_eq!(world.look("collect").await, 8);
        }
        world.has(1, 8);
        assert_eq!(world.look("collect").await, 8);
    }
}

#[tokio::test]
async fn the_busiest_queue_of_a_program_counts() {
    let mut world = World::new();
    world.queues.stored.waiting.store(1_000, Relaxed);
    for expected in [1, 2, 4] {
        assert_eq!(world.look("collect").await, expected);
    }
}

#[tokio::test]
async fn what_waits_for_a_job_starts_its_program() {
    let mut world = World::new();
    assert_eq!(world.look("think").await, 0);
    let kv = world.kv.clone();
    let list = WaitingList {
        kv: &*kv,
        partition: investigate::WAITING_CASES,
    };
    list.ask("case", 0, |_: Option<String>| "a case".to_owned())
        .await
        .unwrap();
    let mut page = list.waiting::<String>(None).await.unwrap();
    assert_eq!(world.look("think").await, 1);

    // Somebody works on it for an hour.
    let in_an_hour = world.clock.now().unix_ms().unwrap() + 60 * 60 * 1000;
    let claimed = list.claim(&page.waiting.remove(0), in_an_hour).await;
    let claimed = claimed.unwrap();
    for _ in 0..15 * LOOKS_IN_A_MINUTE {
        assert_eq!(world.look("think").await, 1);
    }
    list.close(&claimed).await.unwrap();
    assert_eq!(world.look("think").await, 0);
}

/// The record of what was spent is that of the cost counter.
#[tokio::test]
async fn at_the_spending_limit_only_what_stores_logs_goes_on() {
    let mut world = World::new();
    world.has(1_000, 0);
    world
        .queues
        .parsed
        .of(FIRST_PART)
        .waiting
        .store(1_000, Relaxed);
    for expected in [1, 2, 4] {
        assert_eq!(world.look("store").await, expected);
    }
    world.reach_the_spending_limit().await;
    assert_eq!(world.look("store").await, 0);
    assert_eq!(world.look("collect").await, 16);
    // The day is over.
    world.clock.advance_ms(14 * 60 * 60 * 1000);
    assert_eq!(world.look("store").await, 1);
}

#[tokio::test]
async fn copies_cost_something_while_they_run() {
    let mut world = World::new();
    world.queues.parsed.of(FIRST_PART).in_work.store(1, Relaxed);
    // One copy for a minute costs a tenth of a cent, and nobody hears of less than ten cents.
    for _ in 0..=100 * LOOKS_IN_A_MINUTE {
        assert_eq!(world.costs.waiting(), 0);
        assert_eq!(world.look("store").await, 1);
    }
    // The next minutes are not enough for another cost.
    for _ in 0..10 * LOOKS_IN_A_MINUTE {
        world.look("store").await;
    }
    let [cost] = &world.costs.waiting_bodies()[..] else {
        panic!("not one cost");
    };
    let cost: CostLogEntry = serde_json::from_str(cost).unwrap();
    assert_eq!((*cost.cost_microusd, cost.stage), (100_000, Stage::Store));
}

impl World {
    /// Looks for some minutes, and returns how many parts of the tables are open then.
    async fn open_parts_after(&mut self, minutes: usize) -> u64 {
        for _ in 0..minutes * LOOKS_IN_A_MINUTE {
            self.look("store").await;
        }
        u64::from(open_parts(&*self.kv).await.unwrap().newest_last()) + 1
    }

    fn waits_in_part(&self, part: u64, waiting: u64) {
        let part = self.queues.parsed.of(part.try_into().unwrap());
        part.waiting.store(waiting, Relaxed);
    }
}

#[tokio::test]
async fn parts_open_while_the_commits_cannot_keep_up_and_close_when_it_is_calm() {
    let mut world = World::new();
    world.waits_in_part(0, 20_000);
    assert_eq!(world.open_parts_after(30).await, 1);

    world.waits_in_part(0, 100_000);
    assert_eq!(world.open_parts_after(1).await, 2);
    // Now each has 50,000, and the new one needs some time.
    assert_eq!(world.open_parts_after(1).await, 2);
    assert_eq!(world.open_parts_after(4).await, 4);
    // 25,000 for each are not too many.
    assert_eq!(world.open_parts_after(120).await, 4);
    world.waits_in_part(3, 1_000_000);
    assert_eq!(world.open_parts_after(30).await, 8);

    world.waits_in_part(0, 0);
    world.waits_in_part(3, 0);
    assert_eq!(world.open_parts_after(50).await, 8);
    for expected in [4, 2, 1, 1] {
        assert_eq!(world.open_parts_after(61).await, expected);
    }
}

/// Nobody commits then, so what waits says nothing about how fast that is.
#[tokio::test]
async fn no_part_opens_at_the_spending_limit() {
    let mut world = World::new();
    world.reach_the_spending_limit().await;
    world.waits_in_part(0, 1_000_000);
    assert_eq!(world.open_parts_after(10).await, 1);
}

#[test]
fn every_stage_and_job_is_found_by_its_name() {
    for stage in pipeline::Stage::all() {
        assert_eq!(stage.name().parse(), Ok(stage));
    }
    for job in Job::all() {
        assert_eq!(job.name().parse(), Ok(job));
    }
    assert_eq!(
        "event-committer-3".parse(),
        Ok(pipeline::Stage::EventCommitter(3.try_into().unwrap()))
    );
    assert!("event-committer-1000".parse::<pipeline::Stage>().is_err());
    assert!("event-committer-0".parse::<pipeline::Stage>().is_err());
}
