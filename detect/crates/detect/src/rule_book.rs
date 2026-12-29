use std::sync::Arc;

use serde::{Deserialize, Serialize};
use siem_contracts::interfaces::{Clock, Kv, KvKey};
use siem_contracts::settings::{all_records, find_with_version, save_record};
use siem_contracts::{Event, Id, InterfaceError, TimeWindow};

use crate::findings::{earlier, new_trace_id};
use crate::sigma::{NotImported, read_sigma_rule};
use crate::{Rule, StoredEvents};

const OWN_RULES: &str = "own_rule";
const SWITCHES: &str = "rule_switch";
const DAY_MS: u64 = 24 * 60 * 60 * 1000;
/// Each match is a signal. A rule with more would hide other signals from people and from the search for slow attacks.
const MAX_MATCHES_A_DAY: usize = 100;
const MAX_EXAMPLES: usize = 5;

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
    #[error(transparent)]
    NotImported(#[from] NotImported),
    #[error(
        "the rule matches {0} events of the last 24 hours, and each would be a signal. {MAX_MATCHES_A_DAY} are allowed. Add \
         a condition that leaves out what is normal"
    )]
    TooManyMatches(usize),
    #[error("there is no such rule")]
    Unknown,
    #[error(transparent)]
    Interface(#[from] InterfaceError),
}

/// What a rule would have found in the last 24 hours.
#[derive(Debug, Serialize)]
pub struct Trial {
    pub rule: Rule,
    pub events: usize,
    pub matches: usize,
    /// The newest ones.
    pub examples: Vec<Event>,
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

    pub async fn switch(&self, rule_id: &Id, is_on: bool) -> Result<(), RuleError> {
        let known = self.rules().await?;
        if !known.iter().any(|known| known.rule.rule_id == *rule_id) {
            return Err(RuleError::Unknown);
        }
        let switch = RuleSwitch {
            rule_id: rule_id.clone(),
            is_on,
        };
        Ok(save_record(&*self.kv, &key(SWITCHES, rule_id), &switch).await?)
    }

    pub async fn try_out(
        &self,
        sigma: &str,
        stored: &dyn StoredEvents,
        clock: &dyn Clock,
    ) -> Result<Trial, RuleError> {
        let rule = read_sigma_rule(sigma)?;
        let now = clock.now();
        let window = TimeWindow {
            start: earlier(&now, DAY_MS)?,
            end: now,
        };
        let events = stored
            .in_window(&rule.source_id, &window, &new_trace_id())
            .await?;
        let mut examples: Vec<Event> = events
            .iter()
            .filter(|event| rule.is_completed_by(event))
            .cloned()
            .collect();
        let matches = examples.len();
        examples.sort_by(|a, b| b.event_time.cmp(&a.event_time));
        examples.truncate(MAX_EXAMPLES);
        Ok(Trial {
            rule,
            events: events.len(),
            matches,
            examples,
        })
    }

    /// Adds the rule, or changes the one with the same ID.
    pub async fn save(
        &self,
        sigma: &str,
        stored: &dyn StoredEvents,
        clock: &dyn Clock,
    ) -> Result<Rule, RuleError> {
        let trial = self.try_out(sigma, stored, clock).await?;
        if trial.matches > MAX_MATCHES_A_DAY {
            return Err(RuleError::TooManyMatches(trial.matches));
        }
        let kv = &*self.kv;
        let key = key(OWN_RULES, &trial.rule.rule_id);
        let known: Option<(OwnRule, String)> = find_with_version(kv, &key).await?;
        let rule = match &known {
            Some((old, _)) => trial.rule.replacing(&old.rule),
            None => trial.rule,
        };
        let own = OwnRule {
            rule: rule.clone(),
            sigma: sigma.to_owned(),
        };
        let value = serde_json::to_string(&own).expect("a rule is valid JSON");
        match known {
            Some((_, version)) => kv.compare_and_set(&key, &version, &value, None).await?,
            None => kv.put_if_absent(&key, &value, None).await?,
        };
        Ok(rule)
    }
}

fn key(partition: &str, rule_id: &Id) -> KvKey {
    KvKey {
        partition: partition.into(),
        sort: rule_id.to_string(),
    }
}
