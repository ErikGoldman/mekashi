use std::sync::{Arc, LazyLock};
use std::time::Duration;

use argon2::password_hash::phc::PasswordHash;
use argon2::{Argon2, PasswordHasher, PasswordVerifier};
use serde::{Deserialize, Serialize};
use siem_contracts::interfaces::{Kv, KvKey};
use siem_contracts::settings::{find_record, save_record};
use tokio::sync::Semaphore;
use tokio::time::timeout;

use crate::accounts::AccountName;
use crate::error::SignInError;
use crate::secret::new_secret;

const PASSWORDS: &str = "password";
const MIN_CHARACTERS: usize = 12;
const MAX_BYTES: usize = 1024;
/// Each takes 19 MB and a processor for a moment, and a stranger can start them.
const CHECKED_AT_ONCE: usize = 4;
const LONGEST_WAIT: Duration = Duration::from_secs(5);

#[derive(Serialize, Deserialize)]
struct StoredPassword {
    /// Argon2id, with its salt and its costs.
    hash: String,
}

/// Not in the record of the account, because every change of that is shown in the history.
pub(crate) struct Passwords {
    kv: Arc<dyn Kv>,
    free: Arc<Semaphore>,
}

impl Passwords {
    pub fn new(kv: Arc<dyn Kv>) -> Self {
        Self {
            kv,
            free: Arc::new(Semaphore::new(CHECKED_AT_ONCE)),
        }
    }

    /// Takes as long for a name without a password.
    pub async fn is_right(
        &self,
        name: Option<&AccountName>,
        password: String,
    ) -> Result<bool, SignInError> {
        let stored: Option<StoredPassword> = match name {
            Some(name) => find_record(&*self.kv, &key(name)).await?,
            None => None,
        };
        if password.len() > MAX_BYTES {
            return Ok(false);
        }
        self.when_free(move || {
            static NOBODYS: LazyLock<String> = LazyLock::new(|| argon2id(&new_secret()));
            let hash = stored.as_ref().map_or(&*NOBODYS, |stored| &stored.hash);
            let hash = PasswordHash::new(hash).expect("only hashes are stored");
            Argon2::default()
                .verify_password(password.as_bytes(), &hash)
                .is_ok()
        })
        .await
    }

    pub async fn save(&self, name: &AccountName, password: String) -> Result<(), SignInError> {
        let hash = self.when_free(move || argon2id(&password)).await?;
        Ok(save_record(&*self.kv, &key(name), &StoredPassword { hash }).await?)
    }

    async fn when_free<T: Send + 'static>(
        &self,
        work: impl FnOnce() -> T + Send + 'static,
    ) -> Result<T, SignInError> {
        let free = timeout(LONGEST_WAIT, self.free.clone().acquire_owned()).await;
        let place = free
            .map_err(|_| SignInError::Busy)?
            .expect("nobody closes it");
        let done = tokio::task::spawn_blocking(move || {
            let result = work();
            drop(place);
            result
        });
        Ok(done.await.expect("hashing does not panic"))
    }
}

pub(crate) fn check_new_password(password: &str) -> Result<(), SignInError> {
    let is_good = password.chars().count() >= MIN_CHARACTERS && password.len() <= MAX_BYTES;
    match is_good {
        true => Ok(()),
        false => Err(SignInError::NotPossible(format!(
            "A password has at least {MIN_CHARACTERS} characters"
        ))),
    }
}

fn argon2id(password: &str) -> String {
    let hash = Argon2::default().hash_password(password.as_bytes());
    hash.expect("the costs are valid").to_string()
}

fn key(name: &AccountName) -> KvKey {
    KvKey {
        partition: PASSWORDS.into(),
        sort: name.to_string(),
    }
}
