//! Runs the finished committer against a table that others change too, and a service that fails at random.

use std::collections::{HashMap, HashSet};
use std::time::Duration;

use async_trait::async_trait;
use decision_programs::{ProgramClient, built_programs};
use siem_contracts::decisions::CommittingCall::*;
use siem_contracts::decisions::*;

const MAX_ATTEMPTS: u32 = 20;

/// What the service has for one message.
#[derive(Clone)]
struct Case {
    loaded: CommittingReply,
    /// No commit with its rows can ever work.
    is_damaged: bool,
}

struct Service {
    random: fastrand::Rng,
    /// One of so many calls fails, and others change the table as often. 0 is never.
    trouble_in: u32,
    cases: Vec<Case>,
    table: HashMap<Vec<u8>, ParserVersion>,
    has_changed_since_look: bool,
    /// What the last look gave.
    seen: Vec<Option<ParserVersion>>,
    announced: HashSet<u32>,
    commits: usize,
}

impl Service {
    fn new(seed: u64, trouble_in: u32, cases: Vec<Case>) -> Self {
        Self {
            random: fastrand::Rng::with_seed(seed),
            trouble_in,
            seen: vec![None; cases.len()],
            cases,
            table: HashMap::new(),
            has_changed_since_look: true,
            announced: HashSet::new(),
            commits: 0,
        }
    }

    fn has_trouble(&mut self) -> bool {
        self.trouble_in > 0 && self.random.u32(0..self.trouble_in) == 0
    }

    fn item(&self, message: u32) -> Option<(&Vec<u8>, &ParserVersion)> {
        match &self.cases[message as usize].loaded {
            CommittingReply::Item { key, version } => Some((key, version)),
            _ => None,
        }
    }

    fn look(&mut self) -> CommittingReply {
        if self.has_trouble() {
            return CommittingReply::NotDone;
        }
        let stored = |message| self.table.get(self.item(message)?.0).cloned();
        self.seen = (0..self.cases.len() as u32).map(stored).collect();
        self.has_changed_since_look = false;
        CommittingReply::Table(self.seen.clone())
    }

    fn commit(&mut self, messages: &[u32]) -> CommittingReply {
        self.commits += 1;
        let mut added = HashMap::new();
        for &message in messages {
            let (key, version) = self.item(message).expect("only loaded messages have rows");
            let seen = self.seen[message as usize].as_ref();
            assert!(seen.is_none_or(|seen| seen.promotion_seq < version.promotion_seq));
            let twice = added.insert(key.clone(), version.clone());
            assert_eq!(twice, None, "two versions for one key");
        }
        assert!(!added.is_empty());
        if self.has_changed_since_look || self.has_trouble() {
            return CommittingReply::NotDone;
        }
        let is_damaged = |message: &u32| self.cases[*message as usize].is_damaged;
        if messages.iter().any(is_damaged) {
            return CommittingReply::Refused;
        }
        self.table.extend(added);
        self.has_changed_since_look = true;
        if self.has_trouble() {
            return CommittingReply::NotDone;
        }
        CommittingReply::Done
    }

    fn announce(&mut self, messages: &[u32]) -> CommittingReply {
        if self.has_trouble() {
            return CommittingReply::NotDone;
        }
        let heard = messages.iter().map(|&message| {
            let version = self.item(message).map(|(_, version)| version);
            assert_eq!(self.seen[message as usize].as_ref(), version);
            let is_heard = !self.has_trouble();
            if is_heard {
                self.announced.insert(message);
            }
            is_heard
        });
        CommittingReply::Announced(heard.collect())
    }

    /// A newer version of some raw object, as a second committer would store it.
    fn let_others_commit(&mut self) {
        if self.has_trouble() {
            let (key, version) = random_item(&mut self.random);
            let stored = self.table.get(&key);
            if stored.is_none_or(|stored| stored.promotion_seq < version.promotion_seq) {
                self.table.insert(key, version);
                self.has_changed_since_look = true;
            }
        }
    }

    /// The same rule as in the program, but on what really happened.
    fn is_settled(&self, message: u32) -> bool {
        let (Some((_, version)), Some(stored)) = (self.item(message), &self.seen[message as usize])
        else {
            return false;
        };
        stored.promotion_seq > version.promotion_seq
            || stored == version && self.announced.contains(&message)
    }

    fn expected_destination(&self, message: u32, attempt: u32) -> Destination {
        let is_unusable = self.cases[message as usize].loaded == CommittingReply::Unusable;
        if self.is_settled(message) {
            Destination::Succeeded
        } else if is_unusable || attempt >= MAX_ATTEMPTS {
            Destination::DeadLetter
        } else {
            Destination::Retry
        }
    }

    /// If no call failed.
    fn assert_did_all_it_could(&self) {
        for message in 0..self.cases.len() as u32 {
            let is_done = self.is_settled(message) || !self.has_to_be_settled(message);
            assert!(is_done, "message {message}");
        }
        let is_damaged = self.cases.iter().any(|case| case.is_damaged);
        assert!(is_damaged || self.commits <= 1);
    }

    /// False if the message itself can be the reason that it is not settled.
    fn has_to_be_settled(&self, message: u32) -> bool {
        let Some((key, version)) = self.item(message) else {
            return false;
        };
        let has_twin = self.table.get(key).is_some_and(|stored| {
            stored.promotion_seq == version.promotion_seq && stored.parser_id != version.parser_id
        });
        !has_twin && !self.cases[message as usize].is_damaged
    }
}

#[async_trait]
impl Services<Committing> for Service {
    async fn answer(&mut self, call: CommittingCall) -> CommittingReply {
        self.let_others_commit();
        match call {
            Load { message } => self.cases[message as usize].loaded.clone(),
            Look => self.look(),
            Commit { messages } => self.commit(&messages),
            Announce { messages } => self.announce(&messages),
        }
    }
}

fn client() -> ProgramClient<Committing> {
    ProgramClient::of_stage(&built_programs(), Duration::from_secs(20))
}

/// Keys, names and numbers are often equal, or begin alike.
fn random_item(random: &mut fastrand::Rng) -> (Vec<u8>, ParserVersion) {
    let key = random.choice(["", "a", "b", "ab", "c"]).unwrap();
    let promotion_seq = match random.u8(0..20) {
        0 => random.u64(..),
        _ => random.u64(0..=3),
    };
    let parser = random.choice(["p", "p", "p", "p", "", "pq"]).unwrap();
    let version = ParserVersion {
        parser_id: parser.to_string(),
        promotion_seq,
    };
    (key.into(), version)
}

fn random_case(random: &mut fastrand::Rng) -> Case {
    let (key, version) = random_item(random);
    let loaded = match random.u8(0..20) {
        0 => CommittingReply::NotDone,
        1 => CommittingReply::Unusable,
        // The program must not take a reply that makes no sense for a message.
        2 => CommittingReply::Table(vec![]),
        _ => CommittingReply::Item { key, version },
    };
    Case {
        loaded,
        is_damaged: random.u8(0..20) == 0,
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn random_batches_with_random_failures_are_handled_right() {
    const PROGRAMS: u64 = 8;
    let mut checks = tokio::task::JoinSet::new();
    for part in 0..PROGRAMS {
        checks.spawn(check_random_batches(part * 5_000..(part + 1) * 5_000));
    }
    let all_destinations = checks.join_all().await.concat();
    for destination in [
        Destination::Succeeded,
        Destination::Retry,
        Destination::DeadLetter,
    ] {
        let found = all_destinations.iter().filter(|d| **d == destination);
        assert!(
            found.count() > all_destinations.len() / 10,
            "{destination:?}"
        );
    }
}

async fn check_random_batches(seeds: std::ops::Range<u64>) -> Vec<Destination> {
    let program = client();
    let mut all_destinations = Vec::new();
    for seed in seeds {
        let mut random = fastrand::Rng::with_seed(seed);
        let cases: Vec<Case> = (0..random.usize(0..8))
            .map(|_| random_case(&mut random))
            .collect();
        let attempts = cases
            .iter()
            .map(|_| random.u32(MAX_ATTEMPTS - 2..=MAX_ATTEMPTS + 1))
            .collect();
        let start = BatchStart { attempts };
        let trouble_in = random.choice([0, 0, 4, 20]).unwrap();
        let mut service = Service::new(seed, trouble_in, cases);
        let plan = program.run(&start, &mut service).await.unwrap();
        let expected: Vec<_> = (0..)
            .zip(&start.attempts)
            .map(|(message, attempt)| service.expected_destination(message, *attempt))
            .collect();
        assert_eq!(plan.destinations, expected, "seed {seed}");
        if trouble_in == 0 {
            service.assert_did_all_it_could();
        }
        all_destinations.extend(plan.destinations);
    }
    all_destinations
}

#[tokio::test]
async fn a_large_batch_is_handled_fast_enough() {
    const MESSAGES: u32 = 2_000;
    let case = |message: u32| Case {
        loaded: CommittingReply::Item {
            key: format!("{message:064}").into(),
            version: ParserVersion {
                parser_id: "p".into(),
                promotion_seq: 1,
            },
        },
        is_damaged: false,
    };
    let mut service = Service::new(0, 0, (0..MESSAGES).map(case).collect());
    let started = std::time::Instant::now();
    let start = BatchStart {
        attempts: vec![1; MESSAGES as usize],
    };
    let plan = client().run(&start, &mut service).await.unwrap();
    println!("{MESSAGES} messages took {:?}", started.elapsed());
    assert_eq!(
        plan.destinations,
        vec![Destination::Succeeded; MESSAGES as usize]
    );
    assert_eq!(service.commits, 1);
}
