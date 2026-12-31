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
}

#[derive(Debug, Serialize)]
pub struct KnownRule {
    pub rule: Rule,
    /// None for a rule that came with the installation.
    pub sigma: Option<String>,
    pub is_on: bool,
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
        let is_on = |rule: &Rule| {
            let switch = switches
                .iter()
                .find(|switch| switch.rule_id == rule.rule_id);
            switch.is_none_or(|switch| switch.is_on)
        };
        let starter = self.starter.iter().map(|rule| (rule.clone(), None));
        let own: Vec<OwnRule> = all_records(&*self.kv, OWN_RULES).await?;
        let own = own.into_iter().map(|own| (own.rule, Some(own.sigma)));
        let rules = starter.chain(own).map(|(rule, sigma)| KnownRule {
            is_on: is_on(&rule),
            rule,
            sigma,
        });
        Ok(rules.collect())
    }

    /// Those that the detector applies.
    pub(crate) async fn active(&self) -> Result<Vec<Rule>, InterfaceError> {
        let known = self.rules().await?.into_iter();
        Ok(known
            .filter(|known| known.is_on)
            .map(|known| known.rule)
            .collect())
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
        let switch = RuleSwitch {
            rule_id: rule_id.clone(),
            is_on,
        };
        let key = key(SWITCHES, rule_id);
        Ok(editor
            .save(SettingName::DetectionRule, &key, &switch)
            .await?)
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
