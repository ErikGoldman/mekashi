use async_trait::async_trait;
use rusqlite::types::{FromSql, FromSqlError, FromSqlResult, ValueRef};
use rusqlite::{OptionalExtension, Row, Transaction, params};
use siem_contracts::interfaces::{Handler, MAX_MESSAGE_BYTES, Message, Queue, SendFailure};
use siem_contracts::{ErrorKind, InterfaceError, Result, Timestamp};

use crate::database::{LocalDatabase, interface_error};

/// How many succeeded messages stay in the database, so that a person can see what happened.
const KEEP_SUCCEEDED: i64 = 500;

#[derive(Clone, Copy, Debug)]
pub struct QueueSettings {
    /// If a handler does not finish in this time, for example because its process was killed, the
    /// message is delivered again.
    pub lease_ms: i64,
    /// The wait before the first retry. It doubles with every attempt, up to `max_retry_delay_ms`.
    pub first_retry_delay_ms: i64,
    pub max_retry_delay_ms: i64,
}

impl Default for QueueSettings {
    fn default() -> Self {
        Self {
            lease_ms: 60_000,
            first_retry_delay_ms: 1_000,
            max_retry_delay_ms: 300_000,
        }
    }
}

/// One named queue in the local database.
pub struct LocalQueue {
    pub database: LocalDatabase,
    pub name: String,
    pub settings: QueueSettings,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MessageState {
    Waiting,
    InProgress,
    Succeeded,
    DeadLetter,
}

impl MessageState {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Waiting => "waiting",
            Self::InProgress => "in_progress",
            Self::Succeeded => "succeeded",
            Self::DeadLetter => "dead_letter",
        }
    }
}

impl FromSql for MessageState {
    fn column_result(value: ValueRef) -> FromSqlResult<Self> {
        let text = value.as_str()?;
        [
            Self::Waiting,
            Self::InProgress,
            Self::Succeeded,
            Self::DeadLetter,
        ]
        .into_iter()
        .find(|state| state.as_str() == text)
        .ok_or(FromSqlError::InvalidType)
    }
}

/// A message as the database holds it, for people who look into the queue.
#[derive(Clone, Debug)]
pub struct StoredMessage {
    pub message_id: String,
    pub body: String,
    pub state: MessageState,
    /// How often it was delivered so far.
    pub attempt: u32,
    pub sent_at: Timestamp,
    pub finished_at: Option<Timestamp>,
}

/// `succeeded` counts only the messages that are still kept.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct QueueCounts {
    pub waiting: u32,
    pub in_progress: u32,
    pub succeeded: u32,
    pub dead_letter: u32,
}

impl LocalQueue {
    /// Delivers one batch and applies the handler's disposition. Returns the size of the batch.
    ///
    /// Returns `permanent` if the disposition does not list every message exactly once. The whole
    /// batch is then retried.
    pub async fn deliver(&self, handler: &dyn Handler, max_batch: usize) -> Result<usize> {
        let batch = self.lease(max_batch).await?;
        if batch.is_empty() {
            return Ok(0);
        }
        let disposition = handler.handle(&batch).await;
        let is_complete = disposition.lists_each_once(&batch);
        let size = batch.len();
        let settings = self.settings;
        let queue = self.name.clone();
        self.database
            .transact(move |transaction, now| {
                for message in &batch {
                    let id = &message.message_id;
                    let (state, available_at) = if !is_complete || disposition.retry.contains(id) {
                        let delay = retry_delay_ms(&settings, message.attempt);
                        (MessageState::Waiting, now + delay)
                    } else if disposition.dead_letter.contains(id) {
                        (MessageState::DeadLetter, now)
                    } else {
                        (MessageState::Succeeded, now)
                    };
                    finish(transaction, message, state, available_at, now)?;
                }
                forget_old_successes(transaction, &queue)
            })
            .await?;
        if !is_complete {
            let message = "disposition must list every message exactly once";
            return Err(InterfaceError::new(ErrorKind::Permanent, message));
        }
        Ok(size)
    }

    /// Makes every message in progress available at once. Call it when a program starts, and only if
    /// no other program delivers from this queue.
    pub async fn release_leases(&self) -> Result<()> {
        let queue = self.name.clone();
        self.database
            .transact(move |transaction, now| {
                transaction
                    .execute(
                        "UPDATE message SET state = 'waiting', available_at = ?2
                         WHERE queue = ?1 AND state = 'in_progress'",
                        params![queue, now],
                    )
                    .map(|_| ())
                    .map_err(interface_error)
            })
            .await
    }

    pub async fn counts(&self) -> Result<QueueCounts> {
        let queue = self.name.clone();
        self.database
            .transact(move |transaction, _| {
                let rows = transaction
                    .prepare_cached(
                        "SELECT state, count(*) FROM message WHERE queue = ?1 GROUP BY state",
                    )
                    .and_then(|mut statement| {
                        statement
                            .query_map([queue], |row| Ok((row.get(0)?, row.get(1)?)))?
                            .collect::<rusqlite::Result<Vec<(MessageState, u32)>>>()
                    })
                    .map_err(interface_error)?;
                let mut counts = QueueCounts::default();
                for (state, count) in rows {
                    match state {
                        MessageState::Waiting => counts.waiting = count,
                        MessageState::InProgress => counts.in_progress = count,
                        MessageState::Succeeded => counts.succeeded = count,
                        MessageState::DeadLetter => counts.dead_letter = count,
                    }
                }
                Ok(counts)
            })
            .await
    }

    /// The messages sent last, newest first.
    pub async fn recent(&self, limit: u32) -> Result<Vec<StoredMessage>> {
        let queue = self.name.clone();
        self.database
            .transact(move |transaction, _| {
                transaction
                    .prepare_cached(
                        "SELECT id, body, state, attempt, sent_at, finished_at FROM message
                         WHERE queue = ?1 ORDER BY id DESC LIMIT ?2",
                    )
                    .and_then(|mut statement| {
                        statement
                            .query_map(params![queue, limit], to_stored_message)?
                            .collect()
                    })
                    .map_err(interface_error)
            })
            .await
    }

    pub async fn find(&self, message_id: &str) -> Result<StoredMessage> {
        let queue = self.name.clone();
        let message_id = message_id.to_owned();
        self.database
            .transact(move |transaction, _| {
                transaction
                    .query_row(
                        "SELECT id, body, state, attempt, sent_at, finished_at FROM message
                         WHERE queue = ?1 AND id = ?2",
                        params![queue, message_id],
                        to_stored_message,
                    )
                    .optional()
                    .map_err(interface_error)?
                    .ok_or_else(|| InterfaceError::new(ErrorKind::NotFound, message_id))
            })
            .await
    }

    async fn lease(&self, max_batch: usize) -> Result<Vec<Message>> {
        let queue = self.name.clone();
        let lease_ms = self.settings.lease_ms;
        let limit = i64::try_from(max_batch).unwrap_or(i64::MAX);
        self.database
            .transact(move |transaction, now| {
                transaction
                    .prepare_cached(
                        "UPDATE message
                         SET state = 'in_progress', attempt = attempt + 1, available_at = ?2 + ?3
                         WHERE id IN (
                             SELECT id FROM message
                             WHERE queue = ?1 AND state IN ('waiting', 'in_progress')
                                 AND available_at <= ?2
                             ORDER BY id LIMIT ?4
                         )
                         RETURNING id, body, attempt",
                    )
                    .and_then(|mut statement| {
                        let mut leased = statement
                            .query_map(params![queue, now, lease_ms, limit], |row| {
                                Ok((row.get(0)?, row.get(1)?, row.get(2)?))
                            })?
                            .collect::<rusqlite::Result<Vec<(i64, String, u32)>>>()?;
                        // RETURNING gives no order.
                        leased.sort_by_key(|(id, ..)| *id);
                        Ok(leased)
                    })
                    .map(|leased| leased.into_iter().map(to_message).collect())
                    .map_err(interface_error)
            })
            .await
    }
}

#[async_trait]
impl Queue for LocalQueue {
    async fn send(&self, body: &str) -> Result<()> {
        let failures = self.send_batch(&[body.to_owned()]).await?;
        failures
            .into_iter()
            .next()
            .map_or(Ok(()), |failure| Err(failure.error))
    }

    async fn send_batch(&self, bodies: &[String]) -> Result<Vec<SendFailure>> {
        let queue = self.name.clone();
        let (accepted, too_large): (Vec<_>, Vec<_>) = bodies
            .iter()
            .cloned()
            .enumerate()
            .partition(|(_, body)| body.len() < MAX_MESSAGE_BYTES);
        self.database
            .transact(move |transaction, now| {
                for (_, body) in accepted {
                    transaction
                        .execute(
                            "INSERT INTO message (queue, body, state, attempt, available_at, sent_at)
                             VALUES (?1, ?2, 'waiting', 0, ?3, ?3)",
                            params![queue, body, now],
                        )
                        .map_err(interface_error)?;
                }
                Ok(())
            })
            .await?;
        Ok(too_large
            .into_iter()
            .map(|(index, _)| SendFailure {
                index,
                error: InterfaceError::new(ErrorKind::Permanent, "message is too large"),
            })
            .collect())
    }
}

/// Does nothing if the lease ended and someone else has the message by now.
fn finish(
    transaction: &Transaction,
    message: &Message,
    state: MessageState,
    available_at: i64,
    now: i64,
) -> Result<()> {
    let finished_at = (state != MessageState::Waiting).then_some(now);
    transaction
        .execute(
            "UPDATE message SET state = ?1, available_at = ?2, finished_at = ?3
             WHERE id = ?4 AND attempt = ?5 AND state = 'in_progress'",
            params![
                state.as_str(),
                available_at,
                finished_at,
                message.message_id,
                message.attempt
            ],
        )
        .map(|_| ())
        .map_err(interface_error)
}

fn forget_old_successes(transaction: &Transaction, queue: &str) -> Result<()> {
    transaction
        .execute(
            "DELETE FROM message WHERE id IN (
                 SELECT id FROM message WHERE queue = ?1 AND state = 'succeeded'
                 ORDER BY id DESC LIMIT -1 OFFSET ?2
             )",
            params![queue, KEEP_SUCCEEDED],
        )
        .map(|_| ())
        .map_err(interface_error)
}

fn retry_delay_ms(settings: &QueueSettings, attempt: u32) -> i64 {
    let doublings = attempt.saturating_sub(1).min(30);
    settings
        .first_retry_delay_ms
        .saturating_mul(1 << doublings)
        .min(settings.max_retry_delay_ms)
}

fn to_message((id, body, attempt): (i64, String, u32)) -> Message {
    Message {
        message_id: id.to_string(),
        body,
        attempt,
    }
}

fn to_stored_message(row: &Row) -> rusqlite::Result<StoredMessage> {
    let time = |unix_ms| Timestamp::from_unix_ms(unix_ms).expect("written by the clock");
    Ok(StoredMessage {
        message_id: row.get::<_, i64>(0)?.to_string(),
        body: row.get(1)?,
        state: row.get(2)?,
        attempt: row.get(3)?,
        sent_at: time(row.get(4)?),
        finished_at: row.get::<_, Option<i64>>(5)?.map(time),
    })
}
