use std::sync::Arc;

use aws_adapters::DynamoKv;
use aws_config::SdkConfig;
use pipeline::{PipelineTester, TEST_INTERVAL, WEBHOOK_TIME_LIMIT};
use siem_contracts::SystemClock;
use webhooks::HttpWebhooks;

use crate::{SecretPlace, Stopping};

/// What the tests of the whole pipeline need.
#[derive(Clone, Debug, clap::Args)]
pub struct WatchSettings {
    /// The DynamoDB table.
    #[arg(long, env = "SIEM_TABLE")]
    pub table: String,
    #[command(flatten)]
    pub secrets: SecretPlace,
    /// Where senders find the system, such as `https://logs.example.com`.
    #[arg(long, env = "SIEM_ADDRESS")]
    pub address: String,
}

/// Tests the pipeline once a minute. It prints each report as a line of JSON, of which CloudWatch makes the metrics.
pub async fn watch(settings: WatchSettings, config: &SdkConfig, mut stopping: Stopping) {
    let clock = Arc::new(SystemClock);
    let tester = PipelineTester {
        kv: Arc::new(DynamoKv {
            client: aws_sdk_dynamodb::Client::new(config),
            table: settings.table,
            clock: clock.clone(),
        }),
        clock,
        webhooks: Arc::new(HttpWebhooks::new(WEBHOOK_TIME_LIMIT)),
        secrets: Arc::new(settings.secrets.open(config)),
        address: settings.address,
    };
    while !stopping.is_wanted() {
        match tester.test().await {
            Ok(report) => {
                let report = serde_json::to_string(&report).expect("a report is valid JSON");
                println!("{report}");
            }
            Err(error) => tracing::error!(%error, "the pipeline was not tested"),
        }
        stopping.sleep(TEST_INTERVAL).await;
    }
}
