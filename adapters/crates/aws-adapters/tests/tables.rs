//! Storage with its tables in S3 and Glue, as the stand-in has them.

use std::sync::Arc;

use async_trait::async_trait;
use aws_adapters::testing::{StandIn, config, create_bucket, create_database, environment};
use aws_adapters::{S3BlobStore, tables_in};
use iceberg_tables::TablePlace;
use siem_contracts::interfaces::BlobStore;
use support::Place;
use tokio::process::Command;

#[path = "../../../../storage/crates/storage/tests/support/mod.rs"]
mod support;

run_the_scenarios!(AwsPlace::new().await);

const BUCKET: &str = "siem-test";

struct AwsPlace(StandIn);

impl AwsPlace {
    async fn new() -> Self {
        let stand_in = StandIn::start().await;
        create_bucket(&config(&stand_in.url), BUCKET).await;
        create_database(&config(&stand_in.url)).await;
        Self(stand_in)
    }
}

#[async_trait]
impl Place for AwsPlace {
    async fn tables(&self) -> TablePlace {
        tables_in(&config(&self.0.url), BUCKET)
    }

    fn blobs(&self) -> Arc<dyn BlobStore> {
        Arc::new(S3BlobStore::new(&config(&self.0.url), BUCKET))
    }

    fn show_to(&self, checker: &mut Command) {
        checker.args(["aws", BUCKET]).envs(environment(&self.0.url));
    }
}
