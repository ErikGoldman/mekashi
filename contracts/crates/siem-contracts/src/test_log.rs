//! The system tests itself. It sends a log through its public address like any sender, and sees when the detector is finished
//! with it. So operators learn how long logs take, and whether senders can reach the system at all.

use serde::{Deserialize, Serialize};

use crate::interfaces::Kv;
use crate::noted_minutes::{MINUTE_MS, end_of_minute, in_ms, later};
use crate::progress::SourceProgress;
use crate::settings::find_record;
use crate::{Result, SourceId, Timestamp, kv_keys};

/// The secret with the credential of [`test_source`].
pub const TEST_CREDENTIAL: &str = "test-log-credential";

/// A single try can fail for many reasons that pass.
const BELIEVED_FOR_MS: i64 = 5 * MINUTE_MS;
/// The endpoint's clock can be a little behind the one of whoever sends the test logs.
const CLOCKS_DIFFER_MS: i64 = 5_000;

/// Where the test logs come from. No sender outside can have it, and nobody who uses the system sees its logs.
pub fn test_source() -> SourceId {
    "mekashi_test".parse().expect("a valid source ID")
}

/// What the tests have shown so far.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TestState {
    /// None before the first try that worked.
    pub entrance: Option<Entrance>,
    pub did_last_try_fail: bool,
    /// When the log was sent that somebody still waits for. Later ones can be on their way too.
    pub waiting_since: Option<Timestamp>,
    /// Of the newest log that arrived.
    pub last_trip: Option<Trip>,
}

/// When senders could reach the system. Short failures are left out.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Entrance {
    /// After the last time that it was closed. None if nobody ever saw that.
    pub open_again_since: Option<Timestamp>,
    pub seen_open_at: Timestamp,
}

/// How long a test log took from the endpoint to the detector.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Trip {
    pub arrived_at: Timestamp,
    pub total_ms: i64,
    /// Until it was in a raw file. None if nobody knows that any more.
    pub bundling_ms: Option<i64>,
}

impl TestState {
    pub async fn read(kv: &dyn Kv) -> Result<Self> {
        Ok(find_record(kv, &kv_keys::test_state())
            .await?
            .unwrap_or_default())
    }

    /// Returns how long a log takes now, or has taken already. None if no log was on its way.
    pub fn see_arrivals(
        &mut self,
        progress: &SourceProgress,
        now: &Timestamp,
    ) -> Result<Option<i64>> {
        let Some(since) = self.waiting_since.clone() else {
            return Ok(None);
        };
        match Trip::of_newest(progress)? {
            Some((received_at, trip)) if is_it_or_a_later_one(received_at, &since)? => {
                let total_ms = trip.total_ms;
                self.last_trip = Some(trip);
                self.waiting_since = None;
                Ok(Some(total_ms))
            }
            _ => Ok(Some(in_ms(now)? - in_ms(&since)?)),
        }
    }

    pub fn see_entrance(&mut self, is_open: bool, now: &Timestamp) -> Result<()> {
        self.did_last_try_fail = !is_open;
        if is_open {
            let open_again_since = match self.entrance.take() {
                None => None,
                Some(known) if known.is_believed(now)? => known.open_again_since,
                Some(_) => Some(now.clone()),
            };
            self.entrance = Some(Entrance {
                open_again_since,
                seen_open_at: now.clone(),
            });
        }
        Ok(())
    }
}

impl Trip {
    /// With the time at which the log arrived at the endpoint.
    fn of_newest(progress: &SourceProgress) -> Result<Option<(&Timestamp, Self)>> {
        let Some((detected, bundled_at)) = progress.newest_detected() else {
            return Ok(None);
        };
        let start = in_ms(&detected.received_at)?;
        let bundled_at = bundled_at.map(in_ms).transpose()?;
        let trip = Self {
            arrived_at: detected.at.clone(),
            total_ms: in_ms(&detected.at)? - start,
            bundling_ms: bundled_at.map(|at| at - start),
        };
        Ok(Some((&detected.received_at, trip)))
    }
}

/// Of all logs in a minute, only the first one is noted.
fn is_it_or_a_later_one(received_at: &Timestamp, sent_at: &Timestamp) -> Result<bool> {
    let earliest = later(sent_at, -CLOCKS_DIFFER_MS)?;
    Ok(end_of_minute(received_at)? >= end_of_minute(&earliest)?)
}

impl Entrance {
    pub fn is_believed(&self, now: &Timestamp) -> Result<bool> {
        Ok(in_ms(now)? - in_ms(&self.seen_open_at)? <= BELIEVED_FOR_MS)
    }

    /// Nobody could send after this. At most `now`.
    pub fn open_until(&self, now: &Timestamp) -> Result<Timestamp> {
        Ok(match self.is_believed(now)? {
            true => now.clone(),
            false => self.seen_open_at.clone(),
        })
    }
}
