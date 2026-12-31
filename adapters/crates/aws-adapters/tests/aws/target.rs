use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use aws_adapters::testing::{config, create_bucket, create_queue, create_table};
use aws_adapters::{DynamoKv, QueueSettings, S3BlobStore, SecretsManager, SqsQueue};
use aws_config::SdkConfig;
use siem_contracts::interfaces::Handler;
use siem_contracts::testing::suite::{AdapterControls, AdapterTarget};
use siem_contracts::testing::{DuplicatingQueue, FaultTiming, ManualClock};
use siem_contracts::{ErrorKind, Result, Timestamp};
use uuid::Uuid;

use crate::faulty_http::FaultyHttp;

pub const AT_ONCE: QueueSettings = QueueSettings {
    lease: Duration::from_secs(60),
    first_retry_delay: Duration::ZERO,
    max_retry_delay: Duration::ZERO,
    wait: Duration::ZERO,
};

/// A bucket, a table and two queues that nobody else uses.
pub struct Aws {
    config: SdkConfig,
    name: String,
    http: FaultyHttp,
}

impl Aws {
    pub async fn new(url: &str) -> Self {
        let http = FaultyHttp::new();
        let config = config(url).into_builder().http_client(http.clone()).build();
        let aws = Self {
            config,
            name: format!("siem-test-{}", Uuid::new_v4()),
            http,
        };
        create_bucket(&aws.config, &aws.name).await;
        create_table(&aws.config, &aws.name).await;
        aws
    }

    pub fn blobs(&self) -> S3BlobStore {
        S3BlobStore::new(&self.config, &self.name)
    }

    pub fn kv(&self, clock: Arc<ManualClock>) -> DynamoKv {
        DynamoKv {
            client: aws_sdk_dynamodb::Client::new(&self.config),
            table: self.name.clone(),
            clock,
        }
    }

    pub async fn queue(&self, settings: QueueSettings) -> SqsQueue {
        let client = aws_sdk_sqs::Client::new(&self.config);
        create_queue(&self.config, &self.name).await;
        SqsQueue::find(client, &self.name, settings).await.unwrap()
    }

    fn secrets(&self) -> SecretsManager {
        SecretsManager {
            client: aws_sdk_secretsmanager::Client::new(&self.config),
            prefix: format!("{}/", self.name),
        }
    }
}

pub async fn target(url: &str) -> AdapterTarget {
    let aws = Aws::new(url).await;
    let start = Timestamp::try_from("2026-01-01T00:00:00.000Z").unwrap();
    let clock = Arc::new(ManualClock::starting_at(&start));
    let queue = Arc::new(DuplicatingQueue::new(aws.queue(AT_ONCE).await));
    AdapterTarget {
        blobs: Arc::new(aws.blobs()),
        queue: queue.clone(),
        kv: Arc::new(aws.kv(clock.clone())),
        counts: Arc::new(aws.kv(clock.clone())),
        secrets: Arc::new(aws.secrets()),
        clock: clock.clone(),
        controls: Arc::new(AwsControls { aws, clock, queue }),
    }
}

struct AwsControls {
    aws: Aws,
    clock: Arc<ManualClock>,
    queue: Arc<DuplicatingQueue<SqsQueue>>,
}

#[async_trait]
impl AdapterControls for AwsControls {
    fn advance_clock(&self, milliseconds: i64) {
        self.clock.advance_ms(milliseconds);
    }

    async fn put_secret(&self, name: &str, value: &str) {
        let secrets = self.aws.secrets();
        let create = secrets.client.create_secret();
        let create = create.name(format!("{}{name}", secrets.prefix));
        create.secret_string(value).send().await.unwrap();
    }

    fn fail_next(&self, operation: &str, kind: ErrorKind, timing: FaultTiming) {
        self.aws.http.fail_next(operation, kind, timing);
    }

    fn duplicate_next_message(&self) {
        self.queue.duplicate_next();
    }

    fn reverse_next_batch(&self) {
        self.queue.reverse_next();
    }

    async fn deliver_batch(&self, handler: &dyn Handler, max_batch: usize) -> Result<()> {
        let order = self.queue.next_order(handler, max_batch);
        self.queue.queue.deliver(&order, order.max_batch).await?;
        Ok(())
    }

    async fn dead_letter_bodies(&self) -> Vec<String> {
        let queue = &self.queue.queue;
        let dead_letters = queue
            .client
            .receive_message()
            .queue_url(&queue.dead_letter_url);
        let received = dead_letters
            .max_number_of_messages(10)
            .send()
            .await
            .unwrap();
        let messages = received.messages.unwrap_or_default().into_iter();
        messages.filter_map(|message| message.body).collect()
    }
}
