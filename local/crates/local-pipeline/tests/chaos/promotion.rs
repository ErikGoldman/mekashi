//! People who promote parsers, take them back and replay raw files, while everything else goes on.

use std::collections::HashMap;
use std::num::NonZeroU64;
use std::sync::Arc;

use parsers::{
    Candidate, ParserPromoter, STARTER_PARSERS, save_event_times, versions, waiting_proposals,
};
use siem_contracts::interfaces::Kv;
use siem_contracts::settings::default_event_times;
use siem_contracts::testing::{Chaos, Coverage, test_editor};
use siem_contracts::{ActiveParser, NonEmptyText, SourceId, SourceScope, UnlikelyTime};

use crate::{Program, Role, SOURCES, World, source};

/// Reads nothing, so it must never go live.
pub const USELESS: &str = "[]";
/// Older raw files may be gone.
const REPLAYED_DAYS: u32 = 3;

/// Nobody tries again if it fails. The page would show the error.
pub async fn change_a_parser(promoter: &ParserPromoter) {
    let now = promoter.clock.now().unix_ms().unwrap();
    let mut random = fastrand::Rng::with_seed(now.unsigned_abs());
    let source_id = source(random.choice(SOURCES).unwrap());
    match random.u32(0..6) {
        0 => {
            let _ = promoter.replay(&source_id, REPLAYED_DAYS).await;
        }
        1 => {
            let to = NonZeroU64::new(random.u64(1..4)).unwrap();
            let _ = promoter.roll_back(&source_id, to, &person()).await;
        }
        2 => decide_about_a_proposal(promoter, &source_id, random.bool()).await,
        3 => change_the_times(promoter, source_id, &mut random).await,
        _ => {
            let program = new_program(&mut random);
            let candidate = Candidate {
                source_id,
                program: program.parse().unwrap(),
                new_tests: Vec::new(),
                written_by_ai: false,
            };
            let _ = promoter.promote(&candidate, Some(&person())).await;
        }
    }
}

fn person() -> NonEmptyText {
    "a person".parse().unwrap()
}

/// The logs have a fixed time, and the clock goes on. So with the smaller limit more and more of them are too old.
/// Other checks know that all of syslog is read, so only those of the other source may fail.
async fn change_the_times(
    promoter: &ParserPromoter,
    source_id: SourceId,
    random: &mut fastrand::Rng,
) {
    let mut times = default_event_times();
    times.otherwise = match source_id.as_str() {
        "syslog" => UnlikelyTime::UseArrival,
        _ => random
            .choice([UnlikelyTime::Fail, UnlikelyTime::UseArrival])
            .unwrap(),
    };
    times.scope = SourceScope::Source(source_id);
    times.max_hours_late = random.choice([3, 168]).unwrap().try_into().unwrap();
    let editor = test_editor(&*promoter.kv, &*promoter.clock);
    let _ = save_event_times(&editor, &times).await;
}

async fn decide_about_a_proposal(promoter: &ParserPromoter, source_id: &SourceId, accept: bool) {
    let waiting = waiting_proposals(&*promoter.kv, source_id).await;
    for proposal in waiting.unwrap_or_default() {
        if accept {
            let _ = promoter
                .accept_proposal(source_id, &proposal.fingerprint, &person())
                .await;
        } else {
            let _ = promoter
                .reject_proposal(source_id, &proposal.fingerprint)
                .await;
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

/// Every version is still there, the newest has the settings that count now, none has the number of another, and none is useless.
pub async fn check_parsers(world: &World) {
    let calm = Arc::new(Chaos::new(0, 0, Coverage::default()));
    let process = world.start(Role::Promoter, calm);
    let Program::Promoter(promoter) = &process.program else {
        unreachable!("it was started as one");
    };
    assert_eq!(promoter.apply_settings().await.unwrap(), 0);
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
        if version.only_settings_changed == Some(true) {
            let before = version.promotion_seq.get() - 1;
            let before = programs[&NonZeroU64::new(before).unwrap()];
            assert_eq!(before, version.program.as_str());
        }
    }
}
