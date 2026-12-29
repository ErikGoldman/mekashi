//! Runs the finished batcher against a service that fails at random. The proofs cover the order of the
//! steps, so this also shows that the finished program keeps it.

use std::collections::BTreeMap;
use std::time::Duration;

use async_trait::async_trait;
use decision_programs::{ProgramClient, built_programs};
use siem_contracts::decisions::BatchingCall::*;
use siem_contracts::decisions::*;
use siem_contracts::raw_object::{MAX_FRAMED_BYTES, RawRecord};
use siem_contracts::testing::unpack;

const MAX_ATTEMPTS: u32 = 20;
const OBJECT_OVERHEAD: usize = 12;
const RECORD_OVERHEAD: usize = 8;

struct Service {
    random: fastrand::Rng,
    /// One of so many calls fails. 0 is never.
    trouble_in: u32,
    logs: Vec<BatchingReply>,
    /// What the program got.
    loaded: BTreeMap<u32, (Vec<u8>, RawRecord)>,
    /// Of every file that the program tried to save.
    files: Vec<Vec<u32>>,
    steps: u32,
    stored: Vec<u32>,
}

impl Service {
    fn new(seed: u64, trouble_in: u32, logs: Vec<BatchingReply>) -> Self {
        Self {
            random: fastrand::Rng::with_seed(seed),
            trouble_in,
            logs,
            loaded: BTreeMap::new(),
            files: Vec::new(),
            steps: 0,
            stored: Vec::new(),
        }
    }

    fn fails(&mut self) -> bool {
        self.trouble_in > 0 && self.random.u32(0..self.trouble_in) == 0
    }

    fn load(&mut self, message: u32) -> BatchingReply {
        let reply = self.logs[message as usize].clone();
        if let BatchingReply::Log { source, record } = &reply {
            let log = (source.clone(), record.clone());
            assert_eq!(self.loaded.insert(message, log), None);
        }
        reply
    }

    fn check_file(&self, members: &[u32], framed: &[u8]) {
        let is_small = framed.len() <= MAX_FRAMED_BYTES;
        assert!(is_small || members.len() == 1, "{} bytes", framed.len());
        let logs: Vec<_> = members.iter().map(|member| &self.loaded[member]).collect();
        let records = logs.iter().map(|(_, record)| record.clone()).collect();
        assert_eq!(unpack(framed), Some(records));
        assert!(logs.iter().all(|(source, _)| *source == logs[0].0));
    }

    /// Every step comes right after the one before it.
    fn take_step(&mut self, step: u32) {
        assert_eq!(self.steps, step - 1);
    }
}

#[async_trait]
impl Services<Batching> for Service {
    async fn answer(&mut self, call: BatchingCall) -> BatchingReply {
        let is_done = !self.fails();
        let step = match call {
            Load { message } => return self.load(message),
            SaveFile { members, framed } => {
                self.check_file(&members, &framed);
                self.files.push(members);
                self.steps = 0;
                1
            }
            CreateStatus => 2,
            AnnounceFile => 3,
            CountRecords => 4,
            MarkBodies => 5,
        };
        self.take_step(step);
        if is_done {
            self.steps = step;
        }
        if is_done && step == 5 {
            self.stored.extend(self.files.last().unwrap());
        }
        BatchingReply::done_if(is_done)
    }
}

fn log(source: &str, body_bytes: usize) -> BatchingReply {
    BatchingReply::Log {
        source: source.into(),
        record: RawRecord {
            header: b"{}".to_vec(),
            body: vec![b'x'; body_bytes],
        },
    }
}

fn client() -> ProgramClient<Batching> {
    ProgramClient::of_stage(&built_programs(), Duration::from_secs(20))
}

fn random_batch(random: &mut fastrand::Rng) -> (BatchStart, Vec<BatchingReply>) {
    let logs: Vec<_> = (0..random.usize(0..12))
        .map(|_| match random.u8(0..10) {
            0 => BatchingReply::NotDone,
            1 => BatchingReply::Unusable,
            // The program must not take a reply that makes no sense for a log.
            2 => BatchingReply::Done,
            _ => log(
                random.choice(["a", "b", "ab"]).unwrap(),
                random.usize(0..50),
            ),
        })
        .collect();
    let attempts = logs
        .iter()
        .map(|_| random.u32(MAX_ATTEMPTS - 2..=MAX_ATTEMPTS + 1))
        .collect();
    (BatchStart { attempts }, logs)
}

fn expected(service: &Service, start: &BatchStart) -> Vec<Destination> {
    let destination = |(index, attempt): (usize, &u32)| match &service.logs[index] {
        _ if service.stored.contains(&(index as u32)) => Destination::Succeeded,
        BatchingReply::Unusable => Destination::DeadLetter,
        _ if *attempt >= MAX_ATTEMPTS => Destination::DeadLetter,
        _ => Destination::Retry,
    };
    start.attempts.iter().enumerate().map(destination).collect()
}

#[tokio::test]
async fn random_batches_with_random_failures_are_handled_right() {
    let program = client();
    let mut random = fastrand::Rng::with_seed(1);
    let mut all_destinations = Vec::new();
    for seed in 0..20_000 {
        let (start, logs) = random_batch(&mut random);
        let mut service = Service::new(seed, random.u32(0..8), logs);
        let plan = program.run(&start, &mut service).await.unwrap();
        assert_eq!(plan.destinations, expected(&service, &start), "seed {seed}");

        // Each log is in exactly one file, however many steps failed.
        let mut tried = service.files.concat();
        tried.sort_unstable();
        let loaded: Vec<u32> = service.loaded.keys().copied().collect();
        assert_eq!(tried, loaded, "seed {seed}");
        assert!(service.files.iter().all(|members| members.is_sorted()));
        all_destinations.extend(plan.destinations);
    }
    for destination in [
        Destination::Succeeded,
        Destination::Retry,
        Destination::DeadLetter,
    ] {
        let found = all_destinations.iter().filter(|d| **d == destination);
        assert!(found.count() > all_destinations.len() / 10);
    }
}

#[tokio::test]
async fn a_file_is_as_full_as_the_limit_allows() {
    const FILES_LEFT: usize = MAX_FRAMED_BYTES - OBJECT_OVERHEAD - 2 * (RECORD_OVERHEAD + 2);
    let half = FILES_LEFT / 2;
    for (sizes, files) in [
        (vec![half, FILES_LEFT - half], vec![vec![0, 1]]),
        (vec![half, FILES_LEFT - half + 1], vec![vec![0], vec![1]]),
        (vec![MAX_FRAMED_BYTES, 1, 1], vec![vec![0], vec![1, 2]]),
    ] {
        let start = BatchStart {
            attempts: vec![1; sizes.len()],
        };
        let logs = sizes.iter().map(|size| log("a", *size)).collect();
        let mut service = Service::new(0, 0, logs);
        let plan = client().run(&start, &mut service).await.unwrap();
        assert_eq!(service.files, files);
        assert_eq!(plan.destinations, vec![Destination::Succeeded; sizes.len()]);
    }
}

#[tokio::test]
async fn the_largest_batch_is_handled_fast_enough() {
    const MESSAGES: usize = 10_000;
    let start = BatchStart {
        attempts: vec![1; MESSAGES],
    };
    let mut service = Service::new(0, 0, vec![log("a", 100); MESSAGES]);
    let program = client();
    let started = std::time::Instant::now();
    let plan = program.run(&start, &mut service).await.unwrap();
    println!("{MESSAGES} messages took {:?}", started.elapsed());
    assert_eq!(plan.destinations, vec![Destination::Succeeded; MESSAGES]);
}
