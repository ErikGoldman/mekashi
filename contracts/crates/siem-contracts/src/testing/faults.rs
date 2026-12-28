use std::collections::{HashMap, VecDeque};
use std::sync::Mutex;

use crate::{ErrorKind, InterfaceError, Result};

/// `After` models a write that landed although the caller saw an error, such as a timeout.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FaultTiming {
    Before,
    After,
}

/// Errors that a fake returns on demand. Operations are named like `blob.put_new`.
#[derive(Default)]
pub struct Faults {
    planned: Mutex<HashMap<String, VecDeque<(ErrorKind, FaultTiming)>>>,
}

impl Faults {
    /// Makes the next call of `operation` fail. Repeated calls plan further failures in order.
    pub fn fail_next(&self, operation: &str, kind: ErrorKind, timing: FaultTiming) {
        self.planned
            .lock()
            .unwrap()
            .entry(operation.to_owned())
            .or_default()
            .push_back((kind, timing));
    }

    pub(super) async fn around<T>(
        &self,
        operation: &str,
        work: impl Future<Output = Result<T>>,
    ) -> Result<T> {
        let fault = self
            .planned
            .lock()
            .unwrap()
            .get_mut(operation)
            .and_then(VecDeque::pop_front);
        let Some((kind, timing)) = fault else {
            return work.await;
        };
        if timing == FaultTiming::After {
            work.await?;
        }
        Err(InterfaceError::new(
            kind,
            format!("injected fault in {operation}"),
        ))
    }
}
