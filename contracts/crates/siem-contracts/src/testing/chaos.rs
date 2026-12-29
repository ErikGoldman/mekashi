use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, Ordering};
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

/// Gives one kind of trouble to the first call of a seam, for a call that is too rare to leave to chance. All processes of
/// a test share it.
#[derive(Clone, Debug)]
pub struct Aim {
    pub seam: String,
    pub trouble: Trouble,
    has_hit: Arc<AtomicBool>,
}

impl Aim {
    pub fn new(seam: String, trouble: Trouble) -> Self {
        Self {
            seam,
            trouble,
            has_hit: Arc::default(),
        }
    }

    pub fn has_hit(&self) -> bool {
        self.has_hit.load(Ordering::Relaxed)
    }

    fn hits(&self, seam: &str) -> bool {
        self.seam == seam && !self.has_hit.swap(true, Ordering::Relaxed)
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
    aim: Option<Aim>,
}

impl Chaos {
    /// About one call in `trouble_in` has trouble. With 0 none has.
    pub fn new(seed: u64, trouble_in: u32, coverage: Coverage) -> Self {
        Self {
            random: Mutex::new(fastrand::Rng::with_seed(seed)),
            trouble_in,
            crash: Notify::new(),
            coverage,
            aim: None,
        }
    }

    pub fn aimed(self, aim: Option<Aim>) -> Self {
        Self { aim, ..self }
    }

    pub async fn crashed(&self) {
        self.crash.notified().await;
    }

    pub async fn around<T>(&self, seam: &str, work: impl Future<Output = Result<T>>) -> Result<T> {
        let trouble = self.choose(seam);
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

    fn choose(&self, seam: &str) -> Option<Trouble> {
        if self.trouble_in == 0 {
            return None;
        }
        if let Some(aim) = self.aim.as_ref().filter(|aim| aim.hits(seam)) {
            return Some(aim.trouble);
        }
        let mut random = self.random.lock().unwrap();
        let has_trouble = random.u32(0..self.trouble_in) == 0;
        has_trouble.then(|| Trouble::ALL[random.usize(..Trouble::ALL.len())])
    }

    async fn crash<T>(&self) -> T {
        self.crash.notify_one();
        std::future::pending().await
    }
}
