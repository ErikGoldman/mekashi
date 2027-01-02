//! Helps a person who writes a rule: which types of logs there are, which fields they have, and what a log looks like that never
//! arrived here. A model looks for such a log on the web. What it says about its own certainty counts for nothing: this code
//! compares the log with the text of the pages that the provider really opened.

mod evidence;
mod guide;
mod log_type;
mod proposal;
mod question;
mod rule_start;

pub use evidence::{Evidence, Reference, Trust};
pub use guide::{Answer, ExampleWish, Found, GuideError, LogGuide};
pub use log_type::{LogType, LogTypeFields, ShownField};
