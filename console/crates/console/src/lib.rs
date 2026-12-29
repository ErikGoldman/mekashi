//! What people see and set. So far it sends alerts to the channels that they chose, and takes their verdicts.

mod alert_sender;
mod alert_services;
mod channels;
mod payload;
mod receipts;
mod verdicts;

pub use alert_sender::AlertSender;
pub use channels::{ChannelError, channels, save_channel};
pub use payload::UnknownPlaceholder;
pub use receipts::who_has;
pub use verdicts::{Judgment, give_verdict};
