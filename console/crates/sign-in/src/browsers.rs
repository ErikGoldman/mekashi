use std::sync::Arc;

use serde::{Deserialize, Serialize};
use siem_contracts::interfaces::{Clock, Kv, KvKey};
use siem_contracts::settings::find_with_version;
use siem_contracts::{ErrorKind, Timestamp};

use crate::error::SignInError;
use crate::secret::{hash, new_secret};
use crate::times::{DAY_MS, MINUTE_MS, after};

const KNOWN: &str = "known_browser";
const TRIES: &str = "sign_in_tries";
const REMEMBERED_MS: i64 = 400 * DAY_MS;
const COUNTED_MS: i64 = 15 * MINUTE_MS;
const MAX_TRIES: u32 = 10;
const MAX_CONFLICTS: usize = 20;

/// The random name that each browser gets in a cookie.
#[derive(Clone)]
pub struct Browser(String);

impl Browser {
    pub(crate) fn new() -> Self {
        Self(new_secret())
    }

    pub(crate) fn from_cookie(value: &str) -> Self {
        Self(value.to_owned())
    }

    pub(crate) fn cookie(&self) -> &str {
        &self.0
    }

    pub(crate) fn hash(&self) -> String {
        hash(&self.0)
    }
}

/// Limits how many passwords somebody can try for a name.
///
/// A browser in which the person has signed in before has its own count. So a stranger who tries passwords all the time
/// keeps out other strangers, but not the person.
#[derive(Clone)]
pub(crate) struct Browsers {
    pub kv: Arc<dyn Kv>,
    pub clock: Arc<dyn Clock>,
}

#[derive(Serialize, Deserialize)]
struct Tries {
    count: u32,
    forgotten_at: Timestamp,
}

impl Browsers {
    pub async fn remember(&self, name: &str, browser: &Browser) -> Result<(), SignInError> {
        let until = after(&self.clock.now(), REMEMBERED_MS);
        let known = self
            .kv
            .put_if_absent(&known_key(name, browser), "{}", Some(&until))
            .await;
        match known {
            Err(error) if error.kind == ErrorKind::Conflict => Ok(()),
            known => Ok(known.map(|_| ())?),
        }
    }

    /// Call it before a password is checked. Otherwise many tries at the same moment would all pass.
    pub async fn count_try(&self, name: &str, browser: &Browser) -> Result<(), SignInError> {
        let key = self.tries_key(name, browser).await?;
        for _ in 0..MAX_CONFLICTS {
            let found: Option<(Tries, String)> = find_with_version(&*self.kv, &key).await?;
            let (count, forgotten_at) = match &found {
                Some((tries, _)) => (tries.count, tries.forgotten_at.clone()),
                None => (0, after(&self.clock.now(), COUNTED_MS)),
            };
            if count >= MAX_TRIES {
                return Err(SignInError::TooManyTries);
            }
            let tries = Tries {
                count: count + 1,
                forgotten_at,
            };
            let value = serde_json::to_string(&tries).expect("a count is valid JSON");
            let until = Some(&tries.forgotten_at);
            let counted = match &found {
                Some((_, version)) => self.kv.compare_and_set(&key, version, &value, until).await,
                None => self.kv.put_if_absent(&key, &value, until).await,
            };
            match counted {
                Err(error) if error.kind == ErrorKind::Conflict => {}
                counted => return Ok(counted.map(|_| ())?),
            }
        }
        Err(SignInError::Busy)
    }

    async fn tries_key(&self, name: &str, browser: &Browser) -> Result<KvKey, SignInError> {
        let known = known_key(name, browser);
        let sort = match self.kv.get(&known).await {
            Ok(_) => known.sort,
            Err(error) if error.kind == ErrorKind::NotFound => hash(name),
            Err(error) => return Err(error.into()),
        };
        Ok(KvKey {
            partition: TRIES.into(),
            sort,
        })
    }
}

fn known_key(name: &str, browser: &Browser) -> KvKey {
    KvKey {
        partition: KNOWN.into(),
        sort: hash(&format!("{}/{name}", browser.hash())),
    }
}
