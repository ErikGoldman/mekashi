use std::sync::{Arc, Mutex};

use siem_contracts::interfaces::{Clock, Kv};
use siem_contracts::table_parts::{PartNumber, TELL_BEFORE_MS, open_parts};
use siem_contracts::{
    ErrorKind, InterfaceError, InvalidTime, OpenParts, Result, Sha256, Timestamp,
};

/// The rest of the time is for clocks that do not agree.
const ASK_AGAIN_AFTER_MS: i64 = TELL_BEFORE_MS / 2;

/// Spreads raw objects evenly over the open parts of the tables. The same object always gets the same part, because a
/// message can come back after everything that says where its rows went is deleted.
pub struct PartChoice {
    kv: Arc<dyn Kv>,
    clock: Arc<dyn Clock>,
    known: Mutex<Option<Known>>,
}

#[derive(Clone)]
struct Known {
    open: Arc<OpenParts>,
    asked_at_ms: i64,
}

impl PartChoice {
    pub fn new(kv: Arc<dyn Kv>, clock: Arc<dyn Clock>) -> Self {
        Self {
            kv,
            clock,
            known: Mutex::default(),
        }
    }

    /// `received_at` is that of the newest log in the object.
    pub async fn part_for(&self, content: &Sha256, received_at: &Timestamp) -> Result<PartNumber> {
        let open = self.open_parts_known_until(received_at).await?;
        let open_parts = u64::from(open.last_at(received_at)) + 1;
        let first_byte = u64::from_str_radix(&content.as_str()[..2], 16).expect("hex digits");
        let part = PartNumber::try_from(first_byte % open_parts);
        Ok(part.expect("it is not after the last open one"))
    }

    /// Whatever somebody writes later says nothing about this time or an earlier one.
    async fn open_parts_known_until(&self, time: &Timestamp) -> Result<Arc<OpenParts>> {
        let time_ms = time.unix_ms().map_err(no_time)?;
        let known = self.known.lock().expect("nobody panics with it").clone();
        if let Some(known) = known
            && time_ms < known.asked_at_ms + ASK_AGAIN_AFTER_MS
        {
            return Ok(known.open);
        }
        let asked_at_ms = self.clock.now().unix_ms().map_err(no_time)?;
        let open = Arc::new(open_parts(&*self.kv).await?);
        *self.known.lock().expect("nobody panics with it") = Some(Known {
            open: open.clone(),
            asked_at_ms,
        });
        Ok(open)
    }
}

fn no_time(error: InvalidTime) -> InterfaceError {
    InterfaceError::new(ErrorKind::Permanent, error.to_string())
}
