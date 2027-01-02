//! Writes detection rules with AI. A person says in their own words what to look for. A model answers with a rule in the Sigma
//! format and with example logs, and the rule has to pass the same parser and detector as real logs do. Nothing here can
//! save a rule: a person looks at the draft and decides.

mod examples;
mod proposal;
mod question;
mod rule_writer;
mod samples;

pub use rule_writer::{Answer, Draft, RuleWish, RuleWriter, WriteError};
