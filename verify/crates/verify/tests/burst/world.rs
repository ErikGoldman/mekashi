use std::collections::HashMap;
use std::net::SocketAddr;
use std::time::{Duration, Instant};

use local_pipeline::{HeardAlarms, model_providers, router};
use pipeline::{Job, Stage};
use serde::de::DeserializeOwned;
use serde_json::Value;
use siem_contracts::table_parts::FIRST_PART;
use tempfile::TempDir;
use tokio::net::TcpListener;
use verify::world::WorldSettings;

use crate::senders::{Acknowledged, Burst, Sent};
use crate::{LOOK_EVERY, PATIENCE, memory};

// A result may have fewer rows than there are records, so each row has a list of those whose IDs begin alike.
const ARRIVED: &str =
    "SELECT list(DISTINCT record_id) FROM events_current GROUP BY left(record_id, 2)";
const EVENTS_OF_RECORDS: &str = "SELECT list([record_id, events::VARCHAR, different::VARCHAR])
    FROM (
        SELECT record_id, count(*) AS events, count(DISTINCT event_id) AS different
        FROM events_current GROUP BY record_id
    ) GROUP BY left(record_id, 2)";

/// The pipeline as `make local` runs it, with all stages at the same time.
pub struct World {
    world: verify::world::World,
    address: SocketAddr,
}

impl World {
    pub async fn start() -> Self {
        let settings = WorldSettings {
            folder: TempDir::new().unwrap(),
            parser_sandbox: env!("CARGO_BIN_EXE_parser-sandbox").into(),
            batch_interval: Duration::from_secs(2),
            wait_for_more: Duration::from_secs(10),
            model_providers: model_providers(),
        };
        let world = verify::world::World::open(settings).await;
        let pipeline = &world.pipeline;
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        pipeline.show_alerts_at(address).await.unwrap();
        for stage in Stage::all() {
            tokio::spawn(pipeline.clone().keep_running(stage));
        }
        tokio::spawn(pipeline.clone().keep_doing(Job::TidyTables(FIRST_PART)));
        let router = router(pipeline.clone(), HeardAlarms::default());
        tokio::spawn(async move { axum::serve(listener, router).await });
        Self { world, address }
    }

    pub fn address(&self) -> String {
        format!("http://{}", self.address)
    }

    /// When each record could be found with a query for the first time. Ends when all are there, or when patience does.
    pub async fn watch_arrivals(
        &self,
        burst: Burst,
        started: Instant,
    ) -> HashMap<String, Duration> {
        let mut arrivals = HashMap::new();
        while arrivals.len() < burst.requests() as usize && started.elapsed() < PATIENCE {
            tokio::time::sleep(LOOK_EVERY).await;
            let records = self.world.query(ARRIVED).await;
            let seen = started.elapsed();
            for record_id in entries::<String>(records) {
                arrivals.entry(record_id).or_insert(seen);
            }
            let backlog = self.backlog().await;
            println!(
                "{seen:.0?}: {} requests are in the table, {} used, waiting {backlog:?}",
                arrivals.len(),
                memory("VmRSS:")
            );
        }
        arrivals
    }

    pub async fn finish_every_queue(&self, started: Instant) {
        loop {
            let backlog = self.backlog().await;
            println!(
                "{:.0?}: {} used, waiting {backlog:?}",
                started.elapsed(),
                memory("VmRSS:")
            );
            if backlog.is_empty() {
                return;
            }
            assert!(started.elapsed() < PATIENCE, "some stages did not finish");
            tokio::time::sleep(LOOK_EVERY).await;
        }
    }

    /// The messages that each stage still has to finish. It shows which stage cannot keep up.
    async fn backlog(&self) -> Vec<(Stage, u32)> {
        let mut backlog = Vec::new();
        for stage in Stage::all() {
            let counts = stage
                .input(&self.world.pipeline.queues)
                .counts()
                .await
                .unwrap();
            assert_eq!(counts.dead_letter, 0, "{stage:?} gave up a message");
            backlog.push((stage, counts.waiting + counts.in_progress));
        }
        backlog.retain(|(_, messages)| *messages > 0);
        backlog
    }

    pub async fn no_event_is_missing_or_there_twice(&self, sent: &Sent, burst: Burst) {
        let records = self.world.query(EVENTS_OF_RECORDS).await;
        let events: HashMap<String, (String, String)> = entries(records)
            .map(|(record_id, events, different)| (record_id, (events, different)))
            .collect();
        let expected = burst.events_per_request.to_string();
        let expected = (expected.clone(), expected);
        for Acknowledged { record_id, .. } in &sent.acknowledged {
            assert_eq!(events.get(record_id), Some(&expected), "{record_id}");
        }
    }
}

/// All entries of the lists, which are the only column.
fn entries<T: DeserializeOwned>(rows: Vec<Vec<Value>>) -> impl Iterator<Item = T> {
    rows.into_iter()
        .flatten()
        .flat_map(|list| serde_json::from_value::<Vec<T>>(list).expect("a list of these"))
}
