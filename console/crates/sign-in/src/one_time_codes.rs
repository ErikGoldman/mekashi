use std::sync::Arc;

use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use siem_contracts::decisions::{CodeDecision, CodeFacts, DecisionProgram, OneTimeCode};
use siem_contracts::interfaces::{Clock, Kv, KvKey};
use siem_contracts::settings::find_with_version;
use siem_contracts::{ErrorKind, Timestamp};

use crate::error::SignInError;
use crate::secret::{hash, new_secret};
use crate::sign_in::SignInServices;
use crate::times::{after, unix_ms};

/// Random codes that work once and not for long. V39 decides, and only the hash of a code is stored.
#[derive(Clone)]
pub(crate) struct OneTimeCodes {
    kv: Arc<dyn Kv>,
    clock: Arc<dyn Clock>,
    program: Arc<dyn DecisionProgram<OneTimeCode>>,
    /// Of the KV store. One for each kind of code.
    partition: &'static str,
    lifetime_ms: i64,
}

#[derive(Serialize, Deserialize)]
struct Stored<T> {
    expires_at: Timestamp,
    is_used: bool,
    meaning: T,
}

/// A code that somebody has shown, and that may be too old or used.
pub(crate) struct Shown<T> {
    key: KvKey,
    version: String,
    stored: Stored<T>,
}

impl<T> Shown<T> {
    pub fn meaning(&self) -> &T {
        &self.stored.meaning
    }
}

impl OneTimeCodes {
    pub fn new(services: &SignInServices, partition: &'static str, lifetime_ms: i64) -> Self {
        Self {
            kv: services.kv.clone(),
            clock: services.clock.clone(),
            program: services.one_time_code.clone(),
            partition,
            lifetime_ms,
        }
    }

    pub async fn give(&self, meaning: impl Serialize) -> Result<String, SignInError> {
        let code = new_secret();
        let stored = Stored {
            expires_at: after(&self.clock.now(), self.lifetime_ms),
            is_used: false,
            meaning,
        };
        let expires_at = Some(&stored.expires_at);
        self.kv
            .put_if_absent(&self.key(&code), &to_json(&stored), expires_at)
            .await?;
        Ok(code)
    }

    pub async fn find<T: DeserializeOwned>(
        &self,
        code: &str,
    ) -> Result<Option<Shown<T>>, SignInError> {
        let key = self.key(code);
        let found = find_with_version(&*self.kv, &key).await?;
        Ok(found.map(|(stored, version)| Shown {
            key,
            version,
            stored,
        }))
    }

    /// Returns its meaning to the first who may use it, and None to everybody else.
    pub async fn use_up<T: Serialize>(
        &self,
        shown: Shown<T>,
        is_right: bool,
    ) -> Result<Option<T>, SignInError> {
        let Shown {
            key,
            version,
            mut stored,
        } = shown;
        let facts = CodeFacts {
            now: unix_ms(&self.clock.now()),
            expires_at: unix_ms(&stored.expires_at),
            is_used: stored.is_used,
            is_right,
        };
        if self.program.ask(&facts).await? == CodeDecision::Refuse {
            return Ok(None);
        }
        stored.is_used = true;
        let expires_at = Some(&stored.expires_at);
        let noted = self
            .kv
            .compare_and_set(&key, &version, &to_json(&stored), expires_at)
            .await;
        match noted {
            Ok(_) => Ok(Some(stored.meaning)),
            // Somebody else used it at the same moment.
            Err(error) if error.kind == ErrorKind::Conflict => Ok(None),
            Err(error) => Err(error.into()),
        }
    }

    fn key(&self, code: &str) -> KvKey {
        KvKey {
            partition: self.partition.into(),
            sort: hash(code),
        }
    }
}

fn to_json<T: Serialize>(stored: &Stored<T>) -> String {
    serde_json::to_string(stored).expect("a code is valid JSON")
}
