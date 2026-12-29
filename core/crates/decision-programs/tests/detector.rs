//! Runs the finished detector against a service that fails at random.

use std::collections::HashSet;
use std::time::Duration;

use async_trait::async_trait;
use decision_programs::{ProgramClient, built_programs};
use siem_contracts::decisions::DetectingCall::*;
use siem_contracts::decisions::*;

const MAX_ATTEMPTS: u32 = 20;

struct Service {
    random: fastrand::Rng,
    /// One of so many calls fails. 0 is never.
    trouble_in: u32,
    loads: Vec<DetectingReply>,
    /// Which message was loaded last.
    current: usize,
    told: Vec<Told>,
}

/// The candidates of one message that each receiver knows of.
#[derive(Default)]
struct Told {
    people: HashSet<u32>,
    scoring: HashSet<u32>,
    storage: HashSet<u32>,
    is_counted: bool,
    /// The service said that nobody can read the message.
    is_unusable: bool,
}

/// The place of the first event that has enough others before it, found in another way than the program does.
fn first_match(candidate: &Candidate) -> Option<u64> {
    let completes = |place: &usize| candidate.events[*place] == EventRole::Completes;
    let has_enough = |place: &usize| {
        let before = &candidate.events[..*place];
        before
            .iter()
            .filter(|role| **role == EventRole::Counts)
            .count()
            >= candidate.at_least as usize
    };
    let mut places = (0..candidate.events.len()).filter(completes);
    places.find(has_enough).map(|place| place as u64)
}

impl Service {
    fn candidates(&self, message: usize) -> &[Candidate] {
        match &self.loads[message] {
            DetectingReply::Candidates(candidates) => candidates,
            _ => &[],
        }
    }

    fn assert_is_match(&self, candidate: u32, last: u64) {
        let candidate = &self.candidates(self.current)[candidate as usize];
        assert_eq!(first_match(candidate), Some(last), "{candidate:?}");
    }

    fn knows_all(&self, message: usize) -> bool {
        let told = &self.told[message];
        let mut candidates = (0..).zip(self.candidates(message));
        candidates.all(|(index, candidate)| {
            first_match(candidate).is_none()
                || told.scoring.contains(&index)
                    && told.storage.contains(&index)
                    && (!candidate.is_mandatory || told.people.contains(&index))
        })
    }

    fn expected_destination(&self, message: usize, attempt: u32) -> Destination {
        if self.told[message].is_counted {
            Destination::Succeeded
        } else if self.told[message].is_unusable || attempt >= MAX_ATTEMPTS {
            Destination::DeadLetter
        } else {
            Destination::Retry
        }
    }
}

#[async_trait]
impl Services<Detecting> for Service {
    async fn answer(&mut self, call: DetectingCall) -> DetectingReply {
        let has_trouble = self.trouble_in > 0 && self.random.u32(0..self.trouble_in) == 0;
        if let Load { message } = call {
            self.current = message as usize;
            if has_trouble {
                return DetectingReply::NotDone;
            }
            let load = self.loads[self.current].clone();
            self.told[self.current].is_unusable = load == DetectingReply::Unusable;
            return load;
        }
        if let Alert { candidate, last } | Score { candidate, last } | Store { candidate, last } =
            call
        {
            self.assert_is_match(candidate, last);
        }
        if has_trouble {
            return DetectingReply::NotDone;
        }
        let candidates = self.candidates(self.current).to_vec();
        let told = &mut self.told[self.current];
        match call {
            Load { .. } => unreachable!(),
            Alert { candidate, .. } => {
                assert!(candidates[candidate as usize].is_mandatory);
                assert!(told.scoring.is_empty(), "people come first");
                told.people.insert(candidate);
            }
            Score { candidate, .. } => {
                assert!(told.storage.contains(&candidate), "Storage comes first");
                told.scoring.insert(candidate);
            }
            Store { candidate, .. } => {
                told.storage.insert(candidate);
            }
            Count => {
                told.is_counted = true;
                assert!(self.knows_all(self.current));
            }
        }
        DetectingReply::Done
    }
}

fn random_candidate(random: &mut fastrand::Rng) -> Candidate {
    let role = |random: &mut fastrand::Rng| match random.u32(0..4) {
        0 => EventRole::Completes,
        _ => EventRole::Counts,
    };
    Candidate {
        is_mandatory: random.bool(),
        at_least: random.u32(0..5),
        events: (0..random.usize(0..12)).map(|_| role(random)).collect(),
    }
}

fn random_load(random: &mut fastrand::Rng) -> DetectingReply {
    match random.u32(0..8) {
        0 => DetectingReply::Unusable,
        1 => DetectingReply::NotDone,
        _ => {
            let count = random.usize(0..6);
            DetectingReply::Candidates((0..count).map(|_| random_candidate(random)).collect())
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn every_receiver_hears_of_every_match_and_of_nothing_else() {
    let workers = (0..8).map(|worker| tokio::spawn(run_many(worker)));
    for worker in workers.collect::<Vec<_>>() {
        worker.await.unwrap();
    }
}

async fn run_many(worker: u64) {
    let program: ProgramClient<Detecting> =
        ProgramClient::of_stage(&built_programs(), Duration::from_secs(20));
    for round in 0..1_000 {
        let seed = worker * 1_000_000 + round;
        let mut random = fastrand::Rng::with_seed(seed);
        let count = random.usize(0..5);
        let trouble_in = *random.choice(&[0, 3, 20]).unwrap();
        let mut service = Service {
            trouble_in,
            loads: (0..count).map(|_| random_load(&mut random)).collect(),
            current: 0,
            told: (0..count).map(|_| Told::default()).collect(),
            random,
        };
        let attempts: Vec<u32> = (0..count as u32)
            .map(|index| 1 + (seed as u32 + index) % 21)
            .collect();
        let start = BatchStart {
            attempts: attempts.clone(),
        };
        let plan = StageProgram::<Detecting>::run(&program, &start, &mut service)
            .await
            .unwrap();
        for (message, attempt) in attempts.into_iter().enumerate() {
            let expected = service.expected_destination(message, attempt);
            assert_eq!(
                plan.destinations[message], expected,
                "seed {seed}, message {message}"
            );
            let is_loadable = matches!(service.loads[message], DetectingReply::Candidates(_));
            let is_done = service.told[message].is_counted;
            assert!(
                trouble_in > 0 || is_done == is_loadable,
                "seed {seed}: it stopped early"
            );
        }
    }
}
