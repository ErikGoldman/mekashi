use std::sync::Arc;

use pipeline::{PipelineTester, TestReport};
use serde_json::json;
use siem_contracts::interfaces::Clock;
use siem_contracts::progress::{Progress, Step};
use siem_contracts::table_parts::FIRST_PART;
use siem_contracts::test_log::{TEST_CREDENTIAL, TestState, test_source};
use siem_contracts::testing::{FaultTiming, ManualClock, MemoryKv, MemorySecrets, MemoryWebhooks};
use siem_contracts::{ErrorKind, SourceId, Timestamp};

const MINUTE_MS: i64 = 60_000;

struct World {
    clock: Arc<ManualClock>,
    kv: Arc<MemoryKv>,
    webhooks: Arc<MemoryWebhooks>,
    tester: PipelineTester,
}

impl World {
    fn new() -> Self {
        let start: Timestamp = "2026-01-15T10:00:10.000Z".parse().unwrap();
        let clock = Arc::new(ManualClock::starting_at(&start));
        let kv = Arc::new(MemoryKv::new(clock.clone()));
        let webhooks = Arc::new(MemoryWebhooks::default());
        let secrets = Arc::new(MemorySecrets::default());
        secrets.insert(TEST_CREDENTIAL, "a-secret");
        let tester = PipelineTester {
            kv: kv.clone(),
            clock: clock.clone(),
            webhooks: webhooks.clone(),
            secrets,
            address: "https://logs.example.com".to_owned(),
        };
        Self {
            clock,
            kv,
            webhooks,
            tester,
        }
    }

    async fn note(&self, source_id: &SourceId, step: Step, received_at: &Timestamp) {
        let progress = Progress::new(self.kv.clone(), self.clock.clone());
        progress.note(source_id, step, received_at).await.unwrap();
    }

    async fn others_send(&self) {
        let source_id = "syslog".parse().unwrap();
        self.note(&source_id, Step::Received, &self.clock.now())
            .await;
    }

    async fn test_while_others_send(&self) -> TestReport {
        self.others_send().await;
        self.tester.test().await.unwrap()
    }

    fn sent(&self) -> usize {
        self.webhooks.posted().len()
    }

    async fn state(&self) -> TestState {
        TestState::read(&*self.kv).await.unwrap()
    }

    fn close_entrance_once(&self, way: &str) {
        let faults = &self.webhooks.faults;
        faults.fail_next(way, ErrorKind::Retryable, FaultTiming::Before);
    }
}

const NOTHING_ON_ITS_WAY: TestReport = TestReport {
    delay_seconds: None,
    is_entrance_open: true,
};

/// Each log would wake all stages. They would never rest, only because of the test.
#[tokio::test]
async fn while_nobody_sends_nothing_is_sent() {
    let world = World::new();
    world
        .note(&test_source(), Step::Received, &world.clock.now())
        .await;
    for _ in 0..5 {
        assert_eq!(world.tester.test().await.unwrap(), NOTHING_ON_ITS_WAY);
        world.clock.advance_ms(MINUTE_MS);
    }
    assert_eq!(world.sent(), 0);

    world.test_while_others_send().await;
    assert_eq!(world.sent(), 1);
    world.clock.advance_ms(2 * MINUTE_MS);
    world.tester.test().await.unwrap();
    assert_eq!(world.sent(), 1);
}

#[tokio::test]
async fn a_test_log_comes_like_one_of_a_sender() {
    let world = World::new();
    world.test_while_others_send().await;
    let [posted] = &world.webhooks.posted()[..] else {
        panic!("one log was sent");
    };
    assert_eq!(posted.url, "https://logs.example.com/v1/logs/mekashi_test");
    assert_eq!(posted.authorization.as_deref(), Some("Bearer a-secret"));
    assert_eq!(
        posted.body,
        json!({ "sent_at": "2026-01-15T10:00:10.000Z" })
    );
}

#[tokio::test]
async fn the_delay_grows_until_the_log_arrives() {
    let world = World::new();
    let sent_at = world.clock.now();
    assert_eq!(world.test_while_others_send().await, NOTHING_ON_ITS_WAY);
    for minutes in 1..=3 {
        world.clock.advance_ms(MINUTE_MS);
        let report = world.test_while_others_send().await;
        assert_eq!(report.delay_seconds, Some(minutes * 60));
    }
    world
        .note(&test_source(), Step::Bundled(FIRST_PART), &sent_at)
        .await;
    world.clock.advance_ms(30_000);
    world
        .note(&test_source(), Step::Detected(FIRST_PART), &sent_at)
        .await;
    world.clock.advance_ms(30_000);
    assert_eq!(world.tester.test().await.unwrap().delay_seconds, Some(210));
    let trip = world.state().await.last_trip.unwrap();
    assert_eq!((trip.total_ms, trip.bundling_ms), (210_000, Some(180_000)));
}

/// The clock of the endpoint is a little behind, in another minute.
#[tokio::test]
async fn a_log_that_seems_to_arrive_before_it_was_sent_has_arrived() {
    let world = World::new();
    world.clock.advance_ms(50_000);
    world.clock.advance_ms(1);
    let sent_at = world.clock.now();
    world.test_while_others_send().await;
    let received_at = Timestamp::from_unix_ms(sent_at.unix_ms().unwrap() - 2_000).unwrap();
    world
        .note(&test_source(), Step::Detected(FIRST_PART), &received_at)
        .await;
    world.clock.advance_ms(2 * MINUTE_MS);
    world.tester.test().await.unwrap();
    assert_eq!(world.state().await.waiting_since, None);
}

#[tokio::test]
async fn one_failed_try_closes_nothing() {
    let world = World::new();
    world.tester.test().await.unwrap();
    world.clock.advance_ms(MINUTE_MS);
    world.close_entrance_once("webhooks.is_there");
    assert!(!world.tester.test().await.unwrap().is_entrance_open);
    world.clock.advance_ms(MINUTE_MS);
    assert!(world.tester.test().await.unwrap().is_entrance_open);

    let entrance = world.state().await.entrance.unwrap();
    assert_eq!(entrance.open_again_since, None);
    let now = world.clock.now();
    assert_eq!(entrance.open_until(&now).unwrap(), now);
}

/// That the endpoint is there does not show that it takes logs.
#[tokio::test]
async fn after_a_failure_only_a_real_log_opens_the_entrance_again() {
    let world = World::new();
    world.tester.test().await.unwrap();
    let seen_open_at = world.clock.now();
    for _ in 0..7 {
        world.clock.advance_ms(MINUTE_MS);
        world.close_entrance_once("webhooks.post");
        world.others_send().await;
        assert!(!world.tester.test().await.unwrap().is_entrance_open);
    }
    let now = world.clock.now();
    let entrance = world.state().await.entrance.unwrap();
    assert_eq!(entrance.open_until(&now).unwrap(), seen_open_at);

    // By now nobody else sends.
    world.clock.advance_ms(5 * MINUTE_MS);
    assert!(world.tester.test().await.unwrap().is_entrance_open);
    assert_eq!(world.sent(), 1);
    let entrance = world.state().await.entrance.unwrap();
    assert_eq!(entrance.open_again_since, Some(world.clock.now()));
}
