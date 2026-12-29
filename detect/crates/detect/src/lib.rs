//! Finds what the detection rules look for in new events, notices when logs stop, when a source sends far more or fewer than
//! usual, and when weak signals add up, and tells people, Scoring and Storage.

mod candidates;
mod condition;
mod detect_services;
mod detector;
mod fields;
mod findings;
mod pattern;
mod rule;
mod rule_book;
mod sigma;
mod signals;
mod silence_checker;
mod slow_attack_finder;
mod stored_events;
mod volume_checker;

pub use condition::{Condition, Scalar, Test};
pub use detector::Detector;
pub use findings::{CheckReport, SignalOutlet};
pub use pattern::Pattern;
pub use rule::{Earlier, InvalidRule, Rule, starter_rules};
pub use rule_book::{KnownRule, RuleBook, RuleError, Trial};
pub use sigma::{NotImported, read_sigma_rule};
pub use silence_checker::{Silence, SilenceChecker, WatchedSender, watched_senders};
pub use slow_attack_finder::{SlowAttack, SlowAttackFinder, Suspect, slow_attacks};
pub use stored_events::{
    Arrivals, EnoughSignals, QueriedEvents, SourceVolume, StoredEvents, Volumes, WeakSignals,
};
pub use volume_checker::{VolumeChange, VolumeChangeKind, VolumeChecker, volume_changes};
