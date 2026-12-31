//! Runs the adapters against a stand-in for AWS on this machine. It needs no account and costs nothing.

mod faulty_http;
mod target;

use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use aws_adapters::QueueSettings;
use aws_adapters::testing::StandIn;
use siem_contracts::interfaces::{BlobStore, Disposition, Handler, Kv, KvKey, Message, Queue};
use siem_contracts::testing::ManualClock;
use siem_contracts::testing::suite::{ADAPTER_SCENARIOS, run_scenarios};
use siem_contracts::{BlobPath, ErrorKind, Timestamp};
use tokio::runtime::Handle;
use tokio::task::block_in_place;

use crate::target::{AT_ONCE, Aws, target};

#[tokio::test(flavor = "multi_thread")]
async fn aws_adapters_pass_the_adapter_scenarios() {
    let stand_in = StandIn::start().await;
    let new_target = || block_in_place(|| Handle::current().block_on(target(&stand_in.url)));
    run_scenarios(ADAPTER_SCENARIOS, new_target).await;
}

#[derive(Clone, Copy, Default)]
enum Answer {
    #[default]
    Success,
    Retry,
    DeadLetter,
}

/// Gives every message the same answer.
#[derive(Default)]
struct Answers {
    answer: Answer,
    takes: Duration,
    seen: Mutex<Vec<Message>>,
}

#[async_trait]
impl Handler for Answers {
    async fn handle(&self, messages: &[Message]) -> Disposition {
        tokio::time::sleep(self.takes).await;
        self.seen.lock().unwrap().extend(messages.to_vec());
        let mut disposition = Disposition::default();
        let list = match self.answer {
            Answer::Success => &mut disposition.succeeded,
            Answer::Retry => &mut disposition.retry,
            Answer::DeadLetter => &mut disposition.dead_letter,
        };
        list.extend(messages.iter().map(|message| message.message_id.clone()));
        disposition
    }
}

#[tokio::test]
async fn more_messages_than_one_call_can_hold_all_arrive() {
    let stand_in = StandIn::start().await;
    let queue = Aws::new(&stand_in.url).await.queue(AT_ONCE).await;
    let mut bodies: Vec<String> = (0..25)
        .map(|n| format!("{n:02}{}", "x".repeat(199_000)))
        .collect();
    bodies.insert(3, "x".repeat(200_000));

    let failures = queue.send_batch(&bodies).await.unwrap();
    let failed: Vec<_> = failures.iter().map(|f| (f.index, f.error.kind)).collect();
    assert_eq!(failed, [(3, ErrorKind::Permanent)]);

    let handler = Answers::default();
    assert_eq!(queue.deliver(&handler, 20).await.unwrap(), 20);
    assert_eq!(queue.deliver(&handler, 20).await.unwrap(), 5);
    assert_eq!(queue.deliver(&handler, 20).await.unwrap(), 0);
    let mut seen: Vec<String> = handler
        .seen
        .into_inner()
        .unwrap()
        .into_iter()
        .map(|m| m.body)
        .collect();
    seen.sort();
    bodies.remove(3);
    assert_eq!(seen, bodies);
}

#[tokio::test]
async fn a_handler_can_take_longer_than_the_lease() {
    let stand_in = StandIn::start().await;
    let settings = QueueSettings {
        lease: Duration::from_secs(3),
        ..AT_ONCE
    };
    let queue = Aws::new(&stand_in.url).await.queue(settings).await;
    queue.send("a").await.unwrap();
    let slow = Answers {
        takes: Duration::from_secs(6),
        ..Answers::default()
    };
    let other = Answers::default();
    let looks_later = async {
        tokio::time::sleep(Duration::from_secs(5)).await;
        queue.deliver(&other, 1).await.unwrap()
    };
    let (delivered, again) = tokio::join!(queue.deliver(&slow, 1), looks_later);
    assert_eq!((delivered.unwrap(), again), (1, 0));
}

#[tokio::test]
async fn a_message_comes_back_when_its_handler_dies() {
    let stand_in = StandIn::start().await;
    let settings = QueueSettings {
        lease: Duration::from_secs(2),
        ..AT_ONCE
    };
    let queue = Aws::new(&stand_in.url).await.queue(settings).await;
    queue.send("a").await.unwrap();
    let never_ends = Answers {
        takes: Duration::MAX,
        ..Answers::default()
    };
    let dies = tokio::time::timeout(Duration::from_millis(500), queue.deliver(&never_ends, 1));
    assert!(dies.await.is_err());

    let handler = Answers::default();
    assert_eq!(queue.deliver(&handler, 1).await.unwrap(), 0);
    tokio::time::sleep(Duration::from_secs(3)).await;
    assert_eq!(queue.deliver(&handler, 1).await.unwrap(), 1);
    assert_eq!(handler.seen.into_inner().unwrap()[0].attempt, 2);
}

#[tokio::test]
async fn a_finished_message_does_not_come_back_after_its_lease() {
    let stand_in = StandIn::start().await;
    let settings = QueueSettings {
        lease: Duration::from_secs(1),
        ..AT_ONCE
    };
    for answer in [Answer::Success, Answer::DeadLetter] {
        let queue = Aws::new(&stand_in.url).await.queue(settings).await;
        queue.send("a").await.unwrap();
        let handler = Answers {
            answer,
            ..Answers::default()
        };
        assert_eq!(queue.deliver(&handler, 1).await.unwrap(), 1);
        tokio::time::sleep(Duration::from_secs(2)).await;
        assert_eq!(queue.deliver(&handler, 1).await.unwrap(), 0);
    }
}

#[tokio::test]
async fn a_retry_waits() {
    let stand_in = StandIn::start().await;
    let settings = QueueSettings {
        first_retry_delay: Duration::from_secs(2),
        max_retry_delay: Duration::from_secs(2),
        ..AT_ONCE
    };
    let queue = Aws::new(&stand_in.url).await.queue(settings).await;
    queue.send("a").await.unwrap();
    let retries = Answers {
        answer: Answer::Retry,
        ..Answers::default()
    };
    assert_eq!(queue.deliver(&retries, 1).await.unwrap(), 1);
    assert_eq!(queue.deliver(&retries, 1).await.unwrap(), 0);
    tokio::time::sleep(Duration::from_secs(3)).await;
    assert_eq!(queue.deliver(&retries, 1).await.unwrap(), 1);
}

#[tokio::test]
async fn many_records_are_read_together() {
    let stand_in = StandIn::start().await;
    let start = Timestamp::try_from("2026-01-01T00:00:00.000Z").unwrap();
    let aws = Aws::new(&stand_in.url).await;
    let kv = aws.kv(Arc::new(ManualClock::starting_at(&start)));
    let key = |n: usize| KvKey {
        partition: "p".into(),
        sort: format!("{n:03}"),
    };
    // Together they are larger than the 16 MB of one answer.
    let large = "x".repeat(300_000);
    for n in 0..120 {
        kv.put_if_absent(&key(n), &format!("{n}{large}"), None)
            .await
            .unwrap();
    }
    let mut keys: Vec<KvKey> = (0..130).map(key).collect();
    keys.insert(1, key(0));

    let records = kv.batch_get(&keys).await.unwrap();
    let found: Vec<Option<&KvKey>> = records
        .iter()
        .map(|record| record.as_ref().map(|record| &record.key))
        .collect();
    let expected: Vec<Option<&KvKey>> = keys
        .iter()
        .map(|asked| (*asked < key(120)).then_some(asked))
        .collect();
    assert_eq!(found, expected);
}

/// A missing table or bucket must not look like an empty one.
#[tokio::test]
async fn a_wrong_name_is_not_a_missing_record() {
    let stand_in = StandIn::start().await;
    let start = Timestamp::try_from("2026-01-01T00:00:00.000Z").unwrap();
    let aws = Aws::new(&stand_in.url).await;
    let mut kv = aws.kv(Arc::new(ManualClock::starting_at(&start)));
    kv.table = "no-such-table".into();
    let key = KvKey {
        partition: "p".into(),
        sort: "s".into(),
    };
    assert_eq!(kv.get(&key).await.unwrap_err().kind, ErrorKind::Permanent);

    let mut blobs = aws.blobs();
    blobs.bucket = "no-such-bucket".into();
    let path = BlobPath::try_from("raw/a").unwrap();
    assert_eq!(
        blobs.get(&path).await.unwrap_err().kind,
        ErrorKind::Permanent
    );
}
