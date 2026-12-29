//! Runs the finished parse worker against a service that fails at random, and a parser that loses records.

use std::time::Duration;

use async_trait::async_trait;
use decision_programs::{ProgramClient, built_programs};
use siem_contracts::decisions::ParsingCall::*;
use siem_contracts::decisions::*;
use siem_contracts::raw_object::RawRecord;
use siem_contracts::testing::{pack, unpack};

const MAX_ATTEMPTS: u32 = 20;

/// What the service has for one message.
#[derive(Clone)]
struct Case {
    loaded: ParsingReply,
    output: ParsingReply,
}

struct Service {
    random: fastrand::Rng,
    /// One of so many calls fails. 0 is never.
    trouble_in: u32,
    cases: Vec<Case>,
    /// The message that was loaded last.
    current: usize,
    /// How far it is. 0 is that some step failed.
    step: u32,
    handed_on: Vec<usize>,
}

impl Service {
    fn new(seed: u64, trouble_in: u32, cases: Vec<Case>) -> Self {
        Self {
            random: fastrand::Rng::with_seed(seed),
            trouble_in,
            cases,
            current: 0,
            step: 0,
            handed_on: Vec::new(),
        }
    }

    fn load(&mut self, message: u32) -> ParsingReply {
        self.current = message as usize;
        self.step = 1;
        self.cases[self.current].loaded.clone()
    }

    /// The parser gets every record of a file that is whole, and no other file.
    fn parse(&mut self, records: Vec<RawRecord>) -> ParsingReply {
        self.take_step(2);
        let case = &self.cases[self.current];
        assert_eq!(whole_file(&case.loaded), Some(records));
        case.output.clone()
    }

    /// Every step comes right after the one before it.
    fn take_step(&mut self, step: u32) {
        assert_eq!(self.step, step - 1);
        self.step = step;
    }
}

#[async_trait]
impl Services<Parsing> for Service {
    async fn answer(&mut self, call: ParsingCall) -> ParsingReply {
        let step = match call {
            Load { message } => return self.load(message),
            Parse { records } => return self.parse(records),
            SaveFailures => {
                assert!(is_accounted_for(&self.cases[self.current]));
                3
            }
            AnnounceFailures => 4,
            SaveEvents => 5,
            AnnounceEvents => 6,
            CountRecords => 7,
        };
        self.take_step(step);
        let is_done = self.trouble_in == 0 || self.random.u32(0..self.trouble_in) > 0;
        if !is_done {
            self.step = 0;
            return ParsingReply::NotDone;
        }
        if step == 7 {
            self.handed_on.push(self.current);
        }
        ParsingReply::Done
    }
}

fn whole_file(loaded: &ParsingReply) -> Option<Vec<RawRecord>> {
    let ParsingReply::RawFile {
        record_count,
        framed,
    } = loaded
    else {
        return None;
    };
    unpack(framed).filter(|records| !records.is_empty() && records.len() as u64 == *record_count)
}

/// The same rule as in the program, but written in another way.
fn is_accounted_for(case: &Case) -> bool {
    let (Some(records), ParsingReply::Output(output)) = (whole_file(&case.loaded), &case.output)
    else {
        return false;
    };
    let parsed = output.parsed.iter().map(|parsed| parsed.record_index);
    let mut accounted: Vec<u64> = parsed.chain(output.failed.iter().copied()).collect();
    accounted.sort_unstable();
    let events: u128 = output.parsed.iter().map(|p| u128::from(p.events)).sum();
    output.parsed.is_sorted_by_key(|parsed| parsed.record_index)
        && output.failed.is_sorted()
        && accounted.into_iter().eq(0..records.len() as u64)
        && output.parsed.iter().all(|parsed| parsed.events > 0)
        && events == u128::from(output.event_count)
}

fn client() -> ProgramClient<Parsing> {
    ProgramClient::of_stage(&built_programs(), Duration::from_secs(20))
}

fn random_file(random: &mut fastrand::Rng, record_count: u64) -> ParsingReply {
    let bytes = |random: &mut fastrand::Rng| -> Vec<u8> {
        (0..random.usize(0..=4)).map(|_| random.u8(0..3)).collect()
    };
    let records: Vec<RawRecord> = (0..record_count)
        .map(|_| RawRecord {
            header: bytes(random),
            body: bytes(random),
        })
        .collect();
    let mut framed = pack(&records);
    let mut announced = record_count;
    match random.u8(0..20) {
        0 => framed.truncate(random.usize(0..framed.len())),
        1 => framed.push(0),
        2 => *random.choice(&mut framed).unwrap() ^= 1,
        3 => announced += 1,
        4 => return ParsingReply::NotDone,
        5 => return ParsingReply::Unusable,
        // The program must not take a reply that makes no sense for a file.
        6 => return ParsingReply::Done,
        _ => {}
    }
    ParsingReply::RawFile {
        record_count: announced,
        framed,
    }
}

fn random_output(random: &mut fastrand::Rng, record_count: u64) -> ParsingReply {
    let mut output = ParseOutput {
        event_count: 0,
        parsed: vec![],
        failed: vec![],
    };
    for record_index in 0..record_count {
        if random.bool() {
            let events = random.u32(1..=3);
            output.event_count += u64::from(events);
            output.parsed.push(ParsedRecord {
                record_index,
                events,
            });
        } else {
            output.failed.push(record_index);
        }
    }
    match random.u8(0..24) {
        0 => output.failed.push(record_count),
        1 => output.event_count += 1,
        2 => drop(output.parsed.pop()),
        3 => drop(output.failed.pop()),
        4 => output.failed.push(random.u64(0..=8)),
        5 => output.failed.reverse(),
        6 => output.parsed.reverse(),
        7 => return ParsingReply::NotDone,
        8 => return ParsingReply::Done,
        _ => {}
    }
    if let Some(parsed) = random.choice(&mut output.parsed) {
        match random.u8(0..24) {
            0 => parsed.record_index = random.u64(0..=8),
            1 => {
                output.event_count -= u64::from(parsed.events);
                parsed.events = 0;
            }
            _ => {}
        }
    }
    ParsingReply::Output(output)
}

fn random_case(random: &mut fastrand::Rng) -> Case {
    let record_count = random.u64(0..=8);
    Case {
        loaded: random_file(random, record_count),
        output: random_output(random, record_count),
    }
}

#[tokio::test]
async fn random_files_with_random_failures_are_handled_right() {
    let program = client();
    let mut random = fastrand::Rng::with_seed(1);
    let mut all_destinations = Vec::new();
    for seed in 0..40_000 {
        let cases: Vec<Case> = (0..random.usize(0..6))
            .map(|_| random_case(&mut random))
            .collect();
        let attempts = cases
            .iter()
            .map(|_| random.u32(MAX_ATTEMPTS - 2..=MAX_ATTEMPTS + 1))
            .collect();
        let start = BatchStart { attempts };
        let trouble_in = random.choice([0, 0, 5, 20]).unwrap();
        let mut service = Service::new(seed, trouble_in, cases);
        let plan = program.run(&start, &mut service).await.unwrap();

        let expected = |(index, attempt): (usize, &u32)| match &service.cases[index].loaded {
            _ if service.handed_on.contains(&index) => Destination::Succeeded,
            ParsingReply::Unusable => Destination::DeadLetter,
            _ if *attempt >= MAX_ATTEMPTS => Destination::DeadLetter,
            _ => Destination::Retry,
        };
        let expected: Vec<_> = start.attempts.iter().enumerate().map(expected).collect();
        assert_eq!(plan.destinations, expected, "seed {seed}");
        if trouble_in == 0 {
            let good = (0..service.cases.len()).filter(|i| is_accounted_for(&service.cases[*i]));
            assert_eq!(service.handed_on, good.collect::<Vec<_>>(), "seed {seed}");
        }
        all_destinations.extend(plan.destinations);
    }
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

#[tokio::test]
async fn the_largest_file_is_handled_fast_enough() {
    const RECORDS: u32 = 200_000;
    let record = |number: u32| RawRecord {
        header: vec![b'h'; 200],
        body: number.to_le_bytes().repeat(30),
    };
    let records: Vec<RawRecord> = (0..RECORDS).map(record).collect();
    let framed = pack(&records);
    println!("{} bytes", framed.len());
    let case = Case {
        loaded: ParsingReply::RawFile {
            record_count: RECORDS.into(),
            framed,
        },
        output: ParsingReply::Output(ParseOutput {
            event_count: RECORDS.into(),
            parsed: (0..RECORDS.into())
                .map(|record_index| ParsedRecord {
                    record_index,
                    events: 1,
                })
                .collect(),
            failed: vec![],
        }),
    };
    let mut service = Service::new(0, 0, vec![case]);
    let started = std::time::Instant::now();
    let start = BatchStart { attempts: vec![1] };
    let plan = client().run(&start, &mut service).await.unwrap();
    println!("{RECORDS} records took {:?}", started.elapsed());
    assert_eq!(plan.destinations, [Destination::Succeeded]);
}
