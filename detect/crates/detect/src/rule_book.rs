use std::collections::HashMap;
use std::sync::Arc;

use serde::{Deserialize, Serialize};
use siem_contracts::interfaces::{Kv, KvKey};
use siem_contracts::settings::all_records;
use siem_contracts::{Id, InterfaceError, SettingEditor, SettingName};

use crate::{Rule, Trial};

const OWN_RULES: &str = "own_rule";
const SWITCHES: &str = "rule_switch";
/// Each match is a signal. A rule with more would hide other signals from people and from the search for slow attacks.
const MAX_MATCHES_A_DAY: usize = 100;

/// The rules that come with a new installation, and those that people added.
#[derive(Clone)]
pub struct RuleBook {
    pub kv: Arc<dyn Kv>,
    pub starter: Vec<Rule>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct OwnRule {
    rule: Rule,
    /// What the person entered.
    sigma: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct RuleSwitch {
    rule_id: Id,
    is_on: bool,
    /// How often somebody switched it on.
    #[serde(default)]
    times_on: u32,
}

/// A rule that the detector applies.
#[derive(Clone, Debug)]
pub(crate) struct ActiveRule {
    pub rule: Rule,
    times_on: u32,
}

impl ActiveRule {
    /// Changes with the rule, and whenever somebody switches it on. While it was off, nobody counted its events.
    pub fn name(&self) -> String {
        let Rule {
            rule_id,
            rule_version,
            ..
        } = &self.rule;
        format!("{}/{rule_version}/{}", rule_id.as_str(), self.times_on)
    }
}

#[derive(Debug, Serialize)]
pub struct KnownRule {
    pub rule: Rule,
    /// None for a rule that came with the installation.
    pub sigma: Option<String>,
    pub is_on: bool,
    #[serde(skip)]
    times_on: u32,
}

#[derive(Debug, thiserror::Error)]
pub enum RuleError {
    #[error(
        "the rule would have given {0} signals in the last 24 hours. {MAX_MATCHES_A_DAY} are allowed. Add \
         a condition that leaves out what is normal"
    )]
    TooManyMatches(usize),
    #[error("there is no such rule")]
    Unknown,
    #[error(transparent)]
    Interface(#[from] InterfaceError),
}

impl RuleBook {
    pub async fn rules(&self) -> Result<Vec<KnownRule>, InterfaceError> {
        let switches: Vec<RuleSwitch> = all_records(&*self.kv, SWITCHES).await?;
        let switches = switches.into_iter();
        let switches: HashMap<_, _> = switches.map(|it| (it.rule_id.clone(), it)).collect();
        let starter = self.starter.iter().map(|rule| (rule.clone(), None));
        let own: Vec<OwnRule> = all_records(&*self.kv, OWN_RULES).await?;
        let own = own.into_iter().map(|own| (own.rule, Some(own.sigma)));
        let rules = starter.chain(own).map(|(rule, sigma)| {
            let switch = switches.get(&rule.rule_id);
            KnownRule {
                is_on: switch.is_none_or(|switch| switch.is_on),
                times_on: switch.map_or(0, |switch| switch.times_on),
                rule,
                sigma,
            }
        });
        Ok(rules.collect())
    }

    /// Those that the detector applies.
    pub(crate) async fn active(&self) -> Result<Vec<ActiveRule>, InterfaceError> {
        let known = self.rules().await?.into_iter();
        let active = known.filter(|known| known.is_on).map(|known| ActiveRule {
            times_on: known.times_on,
            rule: known.rule,
        });
        Ok(active.collect())
    }

    pub async fn switch(
        &self,
        editor: &SettingEditor<'_>,
        rule_id: &Id,
        is_on: bool,
    ) -> Result<(), RuleError> {
        let known = self.rules().await?;
        if !known.iter().any(|known| known.rule.rule_id == *rule_id) {
            return Err(RuleError::Unknown);
        }
        let replace = |known: Option<RuleSwitch>| {
            let times_on = known.map_or(0, |known| known.times_on);
            Ok(RuleSwitch {
                rule_id: rule_id.clone(),
                is_on,
                times_on: times_on.saturating_add(u32::from(is_on)),
            })
        };
        let key = key(SWITCHES, rule_id);
        editor
            .change(SettingName::DetectionRule, &key, replace)
            .await?;
        Ok(())
    }

    /// Adds the rule, or changes the one with the same ID.
    pub async fn save(&self, editor: &SettingEditor<'_>, trial: Trial) -> Result<Rule, RuleError> {
        if trial.matches > MAX_MATCHES_A_DAY {
            return Err(RuleError::TooManyMatches(trial.matches));
        }
        let key = key(OWN_RULES, &trial.rule.rule_id);
        let replace = |known: Option<OwnRule>| {
            Ok(OwnRule {
                rule: match known {
                    Some(old) => trial.rule.replacing(&old.rule),
                    None => trial.rule,
                },
                sigma: trial.sigma,
            })
        };
        let own = editor
            .change(SettingName::DetectionRule, &key, replace)
            .await?;
        Ok(own.rule)
    }
}

fn key(partition: &str, rule_id: &Id) -> KvKey {
    KvKey {
        partition: partition.into(),
        sort: rule_id.to_string(),
    }
}
