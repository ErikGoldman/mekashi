//! What people could ask for in their own words, one wish for each starter rule. The events that test the starter rule show
//! whether another rule for the same wish is right.

use std::collections::BTreeMap;

use detect::{RuleTests, starter_rules, starter_tests};
use siem_contracts::{Id, SourceId};

pub struct Wish {
    /// The starter rule that does the same.
    pub rule_id: Id,
    pub source_id: SourceId,
    pub text: String,
    pub tests: RuleTests,
}

/// Leaves out the starter rules that the Sigma format cannot express. They have `null` in the file.
///
/// # Panics
/// If a starter rule has no entry, or its cases cannot be read.
pub fn rule_wishes() -> Vec<Wish> {
    let texts: BTreeMap<String, Option<String>> =
        serde_json::from_str(include_str!("rule_wishes.json")).expect("the wishes are valid");
    let mut tests = starter_tests();
    let rules = starter_rules().into_iter();
    let wishes = rules.filter_map(|rule| {
        let text = texts.get(rule.rule_id.as_str());
        let text = text.unwrap_or_else(|| panic!("{} has no wish", rule.rule_id));
        Some(Wish {
            text: text.clone()?,
            tests: tests.remove(&rule.rule_id)?,
            rule_id: rule.rule_id,
            source_id: rule.source_id,
        })
    });
    wishes.collect()
}
