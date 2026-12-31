use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use rusqlite::{Connection, ErrorCode, Transaction, TransactionBehavior};
use siem_contracts::interfaces::Clock;
use siem_contracts::{ErrorKind, InterfaceError, Result, Timestamp};

use crate::blocking;

const SCHEMA: &str = "
    CREATE TABLE IF NOT EXISTS message (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        queue TEXT NOT NULL,
        body TEXT NOT NULL,
        state TEXT NOT NULL,
        attempt INTEGER NOT NULL,
        available_at INTEGER NOT NULL,
        sent_at INTEGER NOT NULL,
        finished_at INTEGER
    );
    CREATE INDEX IF NOT EXISTS message_by_state ON message (queue, state, id);
    CREATE TABLE IF NOT EXISTS kv (
        partition TEXT NOT NULL,
        sort TEXT NOT NULL,
        value TEXT NOT NULL,
        version TEXT NOT NULL,
        expires_at INTEGER,
        PRIMARY KEY (partition, sort)
    ) WITHOUT ROWID;
    CREATE TABLE IF NOT EXISTS group_counts (
        partition TEXT NOT NULL,
        sort TEXT NOT NULL,
        counting INTEGER NOT NULL,
        completing INTEGER NOT NULL,
        reports INTEGER NOT NULL,
        keep_until INTEGER NOT NULL,
        PRIMARY KEY (partition, sort)
    ) WITHOUT ROWID;
    CREATE INDEX IF NOT EXISTS group_counts_by_end ON group_counts (keep_until);
    CREATE TABLE IF NOT EXISTS secret (name TEXT PRIMARY KEY, value TEXT NOT NULL);
";

/// The database behind the local queues, KV store and secrets. Clones share one connection.
#[derive(Clone)]
pub struct LocalDatabase {
    connection: Arc<Mutex<Connection>>,
    clock: Arc<dyn Clock>,
}

impl LocalDatabase {
    pub fn open(file: &Path, clock: Arc<dyn Clock>) -> Result<Self> {
        let connection = connect(file).map_err(interface_error)?;
        Ok(Self {
            connection: Arc::new(Mutex::new(connection)),
            clock,
        })
    }

    /// Runs `work` in one transaction. An error undoes everything it did.
    pub(crate) async fn transact<T: Send + 'static>(
        &self,
        work: impl FnOnce(&Transaction, i64) -> Result<T> + Send + 'static,
    ) -> Result<T> {
        let connection = self.connection.clone();
        let now = unix_ms(&self.clock.now())?;
        blocking(move || {
            // A panic in another call undid its transaction, so the connection is still good.
            let mut connection = connection
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            let transaction = connection
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(interface_error)?;
            let result = work(&transaction, now)?;
            transaction.commit().map_err(interface_error)?;
            Ok(result)
        })
        .await
    }
}

fn connect(file: &Path) -> rusqlite::Result<Connection> {
    let connection = Connection::open(file)?;
    connection.busy_timeout(Duration::from_secs(10))?;
    connection.pragma_update(None, "journal_mode", "WAL")?;
    // With WAL, a lower setting can lose the last commits in a power failure (invariant I1).
    connection.pragma_update(None, "synchronous", "FULL")?;
    connection.execute_batch(SCHEMA)?;
    Ok(connection)
}

pub(crate) fn interface_error(error: rusqlite::Error) -> InterfaceError {
    let kind = match error.sqlite_error_code() {
        Some(
            ErrorCode::DatabaseBusy
            | ErrorCode::DatabaseLocked
            | ErrorCode::DiskFull
            | ErrorCode::SystemIoFailure,
        ) => ErrorKind::Retryable,
        _ => ErrorKind::Permanent,
    };
    InterfaceError::new(kind, error.to_string())
}

pub(crate) fn unix_ms(time: &Timestamp) -> Result<i64> {
    time.unix_ms()
        .map_err(|error| InterfaceError::new(ErrorKind::Permanent, error.to_string()))
}
