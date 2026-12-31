//! A stand-in for AWS on this machine, and empty stores in it. It needs no account and costs nothing.

use std::path::Path;
use std::process::Stdio;
use std::time::Duration;

use aws_config::{BehaviorVersion, Region, SdkConfig};
use aws_sdk_dynamodb::types::{
    AttributeDefinition, BillingMode, KeySchemaElement, KeyType, ScalarAttributeType,
};
use aws_sdk_s3::config::{Credentials, SharedCredentialsProvider};
use tokio::io::{AsyncBufReadExt, BufReader, Lines};
use tokio::process::{Child, ChildStderr, Command};

const REGION: &str = "us-east-1";
const ACCESS_KEY: &str = "test";
const SECRET_KEY: &str = "test";

/// The program in `adapters/python/stand-in-for-aws`. It keeps everything in memory and stops with the test.
pub struct StandIn {
    pub url: String,
    _process: Child,
}

impl StandIn {
    pub async fn start() -> Self {
        let program =
            Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../.venv/bin/stand-in-for-aws");
        // It finds a free port itself. If we looked for one, somebody else could take it before the program starts.
        let mut process = Command::new(&program)
            .args(["--host", "127.0.0.1", "--port", "0"])
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .kill_on_drop(true)
            .spawn()
            .unwrap_or_else(|error| panic!("{}: {error}. Run `make setup`", program.display()));
        let output = process.stderr.take().expect("it is piped");
        let mut lines = BufReader::new(output).lines();
        let url = tokio::time::timeout(Duration::from_secs(60), address_in(&mut lines))
            .await
            .expect("it starts within a minute");
        // It would stop if nobody read what it writes about each request.
        tokio::spawn(async move { while let Ok(Some(_)) = lines.next_line().await {} });
        Self {
            url,
            _process: process,
        }
    }
}

async fn address_in(lines: &mut Lines<BufReader<ChildStderr>>) -> String {
    while let Some(line) = lines.next_line().await.unwrap() {
        if let Some((_, address)) = line.split_once("Running on ") {
            return address.trim().to_owned();
        }
    }
    panic!("the stand-in ended before it was ready");
}

pub fn config(url: &str) -> SdkConfig {
    let credentials = Credentials::new(ACCESS_KEY, SECRET_KEY, None, None, "any will do");
    SdkConfig::builder()
        .behavior_version(BehaviorVersion::latest())
        .region(Region::new(REGION))
        .credentials_provider(SharedCredentialsProvider::new(credentials))
        .endpoint_url(url)
        .build()
}

/// What a program needs to use the stand-in and never AWS itself.
pub fn environment(url: &str) -> [(&'static str, &str); 5] {
    [
        ("AWS_ENDPOINT_URL", url),
        ("AWS_REGION", REGION),
        ("AWS_ACCESS_KEY_ID", ACCESS_KEY),
        ("AWS_SECRET_ACCESS_KEY", SECRET_KEY),
        ("AWS_EC2_METADATA_DISABLED", "true"),
    ]
}

/// For the tables.
pub async fn create_database(config: &SdkConfig) {
    let database = aws_sdk_glue::types::DatabaseInput::builder().name(crate::catalog::DATABASE);
    let client = aws_sdk_glue::Client::new(config);
    let created = client
        .create_database()
        .database_input(database.build().unwrap());
    created.send().await.unwrap();
}

pub async fn create_bucket(config: &SdkConfig, name: &str) {
    let client = crate::S3BlobStore::new(config, name).client;
    client.create_bucket().bucket(name).send().await.unwrap();
}

/// Creates the queue for dead letters too.
pub async fn create_queue(config: &SdkConfig, name: &str) {
    let client = aws_sdk_sqs::Client::new(config);
    for name in [name.to_owned(), format!("{name}_dead")] {
        client.create_queue().queue_name(name).send().await.unwrap();
    }
}

pub async fn create_table(config: &SdkConfig, name: &str) {
    let mut create = aws_sdk_dynamodb::Client::new(config)
        .create_table()
        .table_name(name)
        .billing_mode(BillingMode::PayPerRequest);
    for (key, key_type) in [("partition", KeyType::Hash), ("sort", KeyType::Range)] {
        let attribute = AttributeDefinition::builder()
            .attribute_name(key)
            .attribute_type(ScalarAttributeType::S)
            .build();
        let element = KeySchemaElement::builder()
            .attribute_name(key)
            .key_type(key_type)
            .build();
        create = create
            .attribute_definitions(attribute.unwrap())
            .key_schema(element.unwrap());
    }
    create.send().await.unwrap();
}
