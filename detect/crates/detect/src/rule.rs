use std::num::{NonZeroU32, NonZeroU64};

use serde::{Deserialize, Serialize};
use serde_json::Value;
use siem_contracts::decisions::EventRole;
use siem_contracts::{
    Event, FieldPath, Id, NonEmptyText, Severity, SourceId, TimeWindow, Timestamp,
};

use crate::condition::Condition;
use crate::fields::Fields;

const STARTER_RULES: [&str; 9] = [
    include_str!("../../../rules/aws_cloudtrail_stopped.json"),
    include_str!("../../../rules/aws_root_login_without_mfa.json"),
    include_str!("../../../rules/aws_access_key_created.json"),
    include_str!("../../../rules/aws_account_details_read.json"),
    include_str!("../../../rules/aws_console_login_failed.json"),
    include_str!("../../../rules/google_suspicious_login.json"),
    include_str!("../../../rules/google_many_failed_logins.json"),
    include_str!("../../../rules/ssh_login_after_failures.json"),
    include_str!("../../../rules/ssh_many_failed_logins.json"),
];

/// What to look for in the events of one source.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Rule {
    pub rule_id: Id,
    /// A changed rule needs another version, because the ID of a signal has it.
    pub rule_version: NonZeroU64,
    pub title: NonEmptyText,
    pub source_id: SourceId,
    pub severity: Severity,
    pub mandatory_alert: bool,
    /// A window starts at a multiple of this.
    pub window_seconds: NonZeroU32,
    #[serde(rename = "match")]
    pub completes: Condition,
    /// Without it, every event that completes a match is a signal of its own.
    pub after: Option<Earlier>,
}

/// What has to happen in the same window before the event that completes a match. If both conditions are the same,
/// the rule looks for many events of one kind.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Earlier {
    pub at_least: NonZeroU32,
    #[serde(rename = "match")]
    pub counts: Condition,
    /// Events with different values here have nothing to do with each other, and neither has one without a
    /// value. Each has all places where the parser can put the value.
    pub same: Vec<Vec<FieldPath>>,
}

#[derive(Debug, thiserror::Error)]
pub enum InvalidRule {
    #[error("the rule does not have the right form: {0}")]
    Form(#[from] serde_json::Error),
}

/// The rules of a new installation.
pub fn starter_rules() -> Vec<Rule> {
    let rules = STARTER_RULES.iter().map(|text| Rule::from_json(text));
    rules.collect::<Result<_, _>>().expect("a test reads them")
}

impl Rule {
    pub fn from_json(text: &str) -> Result<Self, InvalidRule> {
        Ok(serde_json::from_str(text)?)
    }

    /// The same rule with the version that comes after an older one, if it is different.
    pub(crate) fn replacing(self, old: &Self) -> Self {
        let same_version = Self {
            rule_version: old.rule_version,
            ..self
        };
        match same_version == *old {
            true => same_version,
            false => Self {
                rule_version: old.rule_version.saturating_add(1),
                ..same_version
            },
        }
    }

    /// Whether the event completes a match, if enough others came before it.
    pub fn is_completed_by(&self, event: &Event) -> bool {
        let role = self.role_of(&Fields::of(event));
        role.is_some_and(EventRole::completes)
    }

    /// None if the event has nothing to do with the rule.
    pub(crate) fn role_of(&self, fields: &Fields) -> Option<EventRole> {
        if fields.event.source_id != self.source_id {
            return None;
        }
        let completes = self.completes.is_met_by(fields);
        let after = self.after.as_ref();
        let counts = after.is_some_and(|after| after.counts.is_met_by(fields));
        match (completes, counts) {
            (true, true) => Some(EventRole::CompletesAndCounts),
            (true, false) => Some(EventRole::Completes),
            (false, true) => Some(EventRole::Counts),
            (false, false) => None,
        }
    }

    /// None if the event has nothing to do with the rule, or the rule looks at each event alone.
    pub(crate) fn group_of(&self, fields: &Fields) -> Option<Group> {
        self.role_of(fields)?;
        self.after.as_ref()?.group_of(fields)
    }

    #[cfg(feature = "testing")]
    pub fn are_in_one_group(&self, one: &Event, other: &Event) -> bool {
        let [one, other] = [one, other].map(|event| self.group_of(&Fields::of(event)));
        one.is_some() && one == other
    }

    pub(crate) fn at_least(&self) -> u32 {
        self.after.as_ref().map_or(0, |after| after.at_least.get())
    }

    /// None if a year has more than four digits.
    pub(crate) fn window_of(&self, time: &Timestamp) -> Option<TimeWindow> {
        let length = i64::from(self.window_seconds.get()) * 1000;
        let start = time.unix_ms().ok()?.div_euclid(length) * length;
        Some(TimeWindow {
            start: Timestamp::from_unix_ms(start).ok()?,
            end: Timestamp::from_unix_ms(start + length).ok()?,
        })
    }
}

impl Earlier {
    /// None if one of the fields has no value.
    fn group_of(&self, fields: &Fields) -> Option<Group> {
        let values = |places: &Vec<FieldPath>| {
            let values = places.iter().flat_map(|place| fields.values_at(place));
            let values: Vec<String> = values.map(Value::to_string).collect();
            (!values.is_empty()).then_some(values)
        };
        self.same.iter().map(values).collect()
    }
}

/// The values of all fields that must be the same, each as JSON.
pub(crate) type Group = Vec<Vec<String>>;
