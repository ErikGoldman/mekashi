//! Finds what the detection rules look for in new events, notices when logs stop, when a source sends far more or fewer than
//! usual, and when weak signals add up, and tells people, Scoring and Storage.

mod candidates;
mod condition;
mod detect_services;
mod detector;
mod event_filter;
mod fields;
mod findings;
mod group_counter;
mod inventory;
mod lateness_checker;
mod look;
mod pattern;
mod rule;
mod rule_book;
mod rule_trials;
mod sigma;
mod signals;
mod silence_checker;
mod slow_attack_finder;
mod stored_events;
mod volume_checker;

pub use condition::{Condition, Scalar, Test};
pub use detector::Detector;
pub use event_filter::EventFilter;
pub use findings::{CheckReport, SignalOutlet};
#[cfg(feature = "testing")]
pub use group_counter::rules_were_first_read_at;
pub use inventory::{
    ImportError, ImportReport, InventoryList, WatchRequest, import_inventory, watch,
};
pub use lateness_checker::{LateKind, LateSender, LateSenders, LatenessChecker, late_senders};
pub use pattern::Pattern;
pub use rule::{Earlier, InvalidRule, Rule, starter_rules};
pub use rule_book::{KnownRule, RuleBook, RuleError};
pub use rule_trials::{RuleTrials, Trial, TrialError};
pub use sigma::{NotImported, read_sigma_rule};
pub use silence_checker::{Silence, SilenceChecker, WatchedSender, watched_senders};
pub use slow_attack_finder::{SlowAttack, SlowAttackFinder, Suspect, slow_attacks};
pub use stored_events::{
    ArrivalGaps, Arrivals, EnoughSignals, HourGap, LogSpending, QueriedEvents, SenderGaps,
    SourceVolume, StoredEvents, StoredObject, Volumes, WeakSignals,
};
pub use volume_checker::{VolumeChange, VolumeChangeKind, VolumeChecker, volume_changes};
