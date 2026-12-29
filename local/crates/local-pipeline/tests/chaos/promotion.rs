//! People who promote parsers, take them back and replay raw files, while everything else goes on.

use std::collections::HashMap;
use std::num::NonZeroU64;

use parsers::{Candidate, ParserPromoter, STARTER_PARSERS, versions};
use siem_contracts::interfaces::Kv;
use siem_contracts::{ActiveParser, SourceId};

use crate::{SOURCES, World, source};

/// Reads nothing, so it must never go live.
pub const USELESS: &str = "[]";
/// Older raw files may be gone.
const REPLAYED_DAYS: u32 = 3;

/// Nobody tries again if it fails. The page would show the error.
pub async fn change_a_parser(promoter: &ParserPromoter) {
    let now = promoter.clock.now().unix_ms().unwrap();
    let mut random = fastrand::Rng::with_seed(now.unsigned_abs());
    let source_id = source(random.choice(SOURCES).unwrap());
    match random.u32(0..4) {
        0 => {
            let _ = promoter.replay(&source_id, REPLAYED_DAYS).await;
        }
        1 => {
            let to = NonZeroU64::new(random.u64(1..4)).unwrap();
            let _ = promoter.roll_back(&source_id, to).await;
        }
        _ => {
            let program = new_program(&mut random);
            let candidate = Candidate {
                source_id,
                program: program.parse().unwrap(),
                new_tests: Vec::new(),
                written_by_ai: false,
            };
            let _ = promoter.promote(&candidate).await;
        }
    }
}

/// All logs are syslog, also those of the other source. So a promotion can repair that source.
fn new_program(random: &mut fastrand::Rng) -> String {
    let syslog = STARTER_PARSERS.iter().find(|it| it.source_id == "syslog");
    match random.u32(0..4) {
        0 => USELESS.to_owned(),
        _ => format!("# {}\n{}", random.u32(..), syslog.unwrap().program),
    }
}

/// Every version is still there, none has the number of another, and none is useless.
pub async fn check_parsers(world: &World) {
    for source_id in SOURCES.map(source) {
        check_versions(&versions_of(&*world.kv, &source_id).await);
    }
}

pub async fn versions_of(kv: &dyn Kv, source_id: &SourceId) -> Vec<ActiveParser> {
    versions(kv, source_id).await.unwrap()
}

fn check_versions(newest_first: &[ActiveParser]) {
    let numbers = newest_first.iter().map(|it| it.promotion_seq.get());
    let count = newest_first.len() as u64;
    assert!(numbers.eq((1..=count).rev()), "a parser version is missing");
    let programs: HashMap<NonZeroU64, &str> = newest_first
        .iter()
        .map(|it| (it.promotion_seq, it.program.as_str()))
        .collect();
    for version in newest_first {
        assert_ne!(version.program.as_str(), USELESS);
        if let Some(old) = version.restores {
            assert!(old < version.promotion_seq);
            assert_eq!(programs[&old], version.program.as_str());
        }
    }
}
