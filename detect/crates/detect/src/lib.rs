//! Finds what the detection rules look for in new events, notices when logs stop, when a source sends far more or fewer than
//! usual, and when weak signals add up, and tells people, Scoring and Storage.

mod arrival_gaps;
mod candidates;
mod condition;
mod detect_services;
mod detector;
mod fields;
mod findings;
mod group_counter;
mod group_notes;
mod inventory;
mod known_groups;
mod lateness_checker;
mod look;
mod pattern;
mod rule;
mod rule_book;
mod rule_trials;
mod seen_event;
mod sigma;
mod signals;
mod silence_checker;
mod slow_attack_finder;
mod stored_events;
mod volume_checker;
mod watched_arrivals;

pub use arrival_gaps::{ArrivalGaps, HourGap, NotedGaps, SenderGaps};
pub use condition::{Condition, Scalar, Test};
pub use detector::Detector;
pub use findings::{CheckReport, SignalOutlet};
pub use inventory::{
    ImportError, ImportReport, InventoryList, WatchRequest, import_inventory, watch,
};
pub use known_groups::KnownGroups;
pub use lateness_checker::{LateKind, LateSender, LateSenders, LatenessChecker, late_senders};
pub use pattern::Pattern;
pub use rule::{Earlier, InvalidRule, Rule, starter_rules};
pub use rule_book::{KnownRule, RuleBook, RuleError};
pub use rule_trials::{RuleTrials, Trial, TrialError};
pub use sigma::{NotImported, read_sigma_rule};
pub use silence_checker::{Silence, SilenceChecker, WatchedSender, watched_senders};
pub use slow_attack_finder::{SlowAttack, SlowAttackFinder, Suspect, slow_attacks};
pub use stored_events::{
    EnoughSignals, LogSpending, QueriedEvents, SourceVolume, StoredEvents, Volumes, WeakSignals,
};
pub use volume_checker::{VolumeChange, VolumeChangeKind, VolumeChecker, volume_changes};
pub use watched_arrivals::WatchedArrivals;
