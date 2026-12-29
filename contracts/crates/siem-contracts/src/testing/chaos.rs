use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use tokio::sync::Notify;

use crate::{ErrorKind, InterfaceError, Result};

/// What can go wrong when one process calls another.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Trouble {
    ErrorBefore,
    /// The call did its work, and the caller does not know.
    ErrorAfter,
    CrashBefore,
    CrashAfter,
    /// Others get ahead of the caller.
    Delay,
}

impl Trouble {
    pub const ALL: [Self; 5] = [
        Self::ErrorBefore,
        Self::ErrorAfter,
        Self::CrashBefore,
        Self::CrashAfter,
        Self::Delay,
    ];
}

/// Counts which trouble each seam had, so that a test can show that it left none out.
#[derive(Clone, Default)]
pub struct Coverage(Arc<Mutex<BTreeMap<String, BTreeMap<Trouble, u64>>>>);

impl Coverage {
    fn visit(&self, seam: &str, trouble: Option<Trouble>) {
        let mut seams = self.0.lock().unwrap();
        let troubles = seams.entry(seam.to_owned()).or_default();
        if let Some(trouble) = trouble {
            *troubles.entry(trouble).or_default() += 1;
        }
    }

    pub fn seams(&self) -> Vec<String> {
        self.0.lock().unwrap().keys().cloned().collect()
    }

    /// Every seam that was used, with the troubles that it never had.
    pub fn gaps(&self) -> Vec<(String, Vec<Trouble>)> {
        let seams = self.0.lock().unwrap();
        seams
            .iter()
            .map(|(seam, had)| {
                let missing = Trouble::ALL.into_iter().filter(|t| !had.contains_key(t));
                (seam.clone(), missing.collect::<Vec<_>>())
            })
            .filter(|(_, missing)| !missing.is_empty())
            .collect()
    }
}

/// Makes the calls of one process fail at random. The same seed makes the same choices.
///
/// A crash is a call that never returns. [`Chaos::crashed`] tells the test, which then drops the
/// process with everything it had in memory.
pub struct Chaos {
    random: Mutex<fastrand::Rng>,
    trouble_in: u32,
    crash: Notify,
    coverage: Coverage,
}

impl Chaos {
    /// About one call in `trouble_in` has trouble. With 0 none has.
    pub fn new(seed: u64, trouble_in: u32, coverage: Coverage) -> Self {
        Self {
            random: Mutex::new(fastrand::Rng::with_seed(seed)),
            trouble_in,
            crash: Notify::new(),
            coverage,
        }
    }

    pub async fn crashed(&self) {
        self.crash.notified().await;
    }

    pub async fn around<T>(&self, seam: &str, work: impl Future<Output = Result<T>>) -> Result<T> {
        let trouble = self.choose();
        self.coverage.visit(seam, trouble);
        let lost = || {
            let message = format!("{trouble:?} in {seam}");
            Err(InterfaceError::new(ErrorKind::Retryable, message))
        };
        match trouble {
            None => work.await,
            Some(Trouble::ErrorBefore) => lost(),
            Some(Trouble::ErrorAfter) => {
                work.await?;
                lost()
            }
            Some(Trouble::CrashBefore) => self.crash().await,
            Some(Trouble::CrashAfter) => {
                let _ = work.await;
                self.crash().await
            }
            Some(Trouble::Delay) => {
                let turns = self.random.lock().unwrap().u32(1..50);
                for _ in 0..turns {
                    tokio::task::yield_now().await;
                }
                work.await
            }
        }
    }

    fn choose(&self) -> Option<Trouble> {
        let mut random = self.random.lock().unwrap();
        let has_trouble = self.trouble_in > 0 && random.u32(0..self.trouble_in) == 0;
        has_trouble.then(|| Trouble::ALL[random.usize(..Trouble::ALL.len())])
    }

    async fn crash<T>(&self) -> T {
        self.crash.notify_one();
        std::future::pending().await
    }
}
