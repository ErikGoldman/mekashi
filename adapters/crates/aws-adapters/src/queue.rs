use std::collections::HashSet;
use std::convert::Infallible;
use std::time::Duration;

use async_trait::async_trait;
use aws_sdk_sqs::Client;
use aws_sdk_sqs::config::retry::RetryConfig;
use aws_sdk_sqs::types::{
    BatchResultErrorEntry, ChangeMessageVisibilityBatchRequestEntry,
    DeleteMessageBatchRequestEntry, MessageSystemAttributeName, QueueAttributeName,
    SendMessageBatchRequestEntry,
};
use futures::StreamExt;
use futures::future::join_all;
use futures::stream;
use siem_contracts::interfaces::{
    AmountOfWork, Handler, MAX_MESSAGE_BYTES, Message, Queue, SendFailure, Work,
};
use siem_contracts::{ErrorKind, InterfaceError, Result};

use crate::errors::interface_error;
use crate::permanent;
use crate::queue::body::{ENCODING, WireBody};

mod body;

/// The most messages in one call of SQS.
const MAX_CALL_MESSAGES: usize = 10;
/// More at the same time are not faster.
const CALLS_AT_ONCE: usize = 20;
/// The most bytes in one call of SQS, for all its messages together.
const MAX_CALL_BYTES: usize = 1024 * 1024;
/// SQS allows no longer lease and no longer wait for a retry.
const MAX_INVISIBLE: Duration = Duration::from_secs(12 * 60 * 60);

#[derive(Clone, Copy, Debug)]
pub struct QueueSettings {
    /// A message comes back this long after its handler died. A living handler can take longer.
    pub lease: Duration,
    /// The wait before the first retry. It doubles with every attempt, up to `max_retry_delay`.
    pub first_retry_delay: Duration,
    pub max_retry_delay: Duration,
    /// How long one delivery waits for messages, at most 20 seconds.
    pub wait: Duration,
}

impl Default for QueueSettings {
    fn default() -> Self {
        Self {
            lease: Duration::from_secs(60),
            first_retry_delay: Duration::from_secs(1),
            max_retry_delay: Duration::from_secs(300),
            wait: Duration::from_secs(20),
        }
    }
}

/// A standard queue, not a FIFO queue.
pub struct SqsQueue {
    pub client: Client,
    pub url: String,
    pub dead_letter_url: String,
    pub settings: QueueSettings,
}

/// The receipt is what SQS wants to see before it changes the message.
struct Received {
    message: Message,
    receipt: String,
    body: WireBody,
}

impl SqsQueue {
    /// The dead letters are in a second queue, with `_dead` at the end of its name.
    pub async fn find(client: Client, name: &str, settings: QueueSettings) -> Result<Self> {
        Ok(Self {
            url: find_url(&client, name).await?,
            dead_letter_url: find_url(&client, &format!("{name}_dead")).await?,
            client,
            settings,
        })
    }

    /// Delivers one batch and applies the handler's disposition. Returns the size of the batch, which can be 0.
    ///
    /// Returns `permanent` if the disposition does not list every message exactly once. The whole batch is then
    /// retried.
    pub async fn deliver(&self, handler: &dyn Handler, max_batch: usize) -> Result<usize> {
        let batch = self.receive(max_batch).await?;
        if batch.is_empty() {
            return Ok(0);
        }
        let messages: Vec<Message> = batch.iter().map(|got| got.message.clone()).collect();
        let disposition = tokio::select! {
            disposition = handler.handle(&messages) => disposition,
            never = self.keep_leases(&batch) => match never {},
        };
        if !disposition.lists_each_once(&messages) {
            self.retry_later(&batch.iter().collect::<Vec<_>>()).await?;
            let message = "disposition must list every message exactly once";
            return Err(permanent(message));
        }
        let listed_in = |ids: &[String]| -> Vec<&Received> {
            let is_listed = |got: &&Received| ids.contains(&got.message.message_id);
            batch.iter().filter(is_listed).collect()
        };
        // Each list is applied even if another one fails. What stays in the queue only comes again.
        let results = [
            self.delete(&listed_in(&disposition.succeeded)).await,
            self.retry_later(&listed_in(&disposition.retry)).await,
            self.move_to_dead_letters(&listed_in(&disposition.dead_letter))
                .await,
        ];
        results.into_iter().collect::<Result<()>>()?;
        Ok(batch.len())
    }

    /// Asks again as long as SQS has more, because it returns few messages at a time.
    async fn receive(&self, max_batch: usize) -> Result<Vec<Received>> {
        let mut batch = self.receive_some(max_batch, self.settings.wait).await?;
        let mut has_more = batch.len() == MAX_CALL_MESSAGES;
        while has_more && batch.len() < max_batch {
            let wanted = max_batch - batch.len();
            let calls = wanted.div_ceil(MAX_CALL_MESSAGES).min(CALLS_AT_ONCE);
            let calls = (0..calls)
                .map(|call| self.receive_some(wanted - call * MAX_CALL_MESSAGES, Duration::ZERO));
            // What came already must not wait. The next delivery reports an error that stays.
            let answers: Vec<_> = join_all(calls).await.into_iter().flatten().collect();
            has_more = answers.iter().any(|some| some.len() == MAX_CALL_MESSAGES);
            batch.extend(answers.into_iter().flatten());
        }
        let mut seen = HashSet::new();
        // SQS can deliver two copies of a message together. The other copy comes back when its lease ends.
        batch.retain(|got| seen.insert(got.message.message_id.clone()));
        Ok(batch)
    }

    async fn receive_some(&self, limit: usize, wait: Duration) -> Result<Vec<Received>> {
        let limit = limit.clamp(1, MAX_CALL_MESSAGES);
        let answer = self
            .client
            .receive_message()
            .queue_url(&self.url)
            .max_number_of_messages(i32::try_from(limit).expect("at most 10"))
            .visibility_timeout(seconds(self.settings.lease))
            .wait_time_seconds(seconds(wait))
            .message_system_attribute_names(MessageSystemAttributeName::ApproximateReceiveCount)
            .message_attribute_names(ENCODING)
            .send()
            .await
            .map_err(interface_error)?;
        let received = answer.messages.unwrap_or_default().into_iter();
        Ok(received.filter_map(to_received).collect())
    }

    async fn keep_leases(&self, batch: &[Received]) -> Infallible {
        let messages: Vec<&Received> = batch.iter().collect();
        loop {
            tokio::time::sleep(self.settings.lease / 3).await;
            if let Err(error) = self.hide(&messages, |_| self.settings.lease).await {
                tracing::warn!(%error, "messages may be delivered twice, because their lease cannot be extended");
            }
        }
    }

    async fn retry_later(&self, messages: &[&Received]) -> Result<()> {
        self.hide(messages, |message| {
            retry_delay(&self.settings, message.attempt)
        })
        .await
    }

    async fn hide(
        &self,
        messages: &[&Received],
        time: impl Fn(&Message) -> Duration,
    ) -> Result<()> {
        let calls = messages.chunks(MAX_CALL_MESSAGES);
        all_done(calls.map(|some| self.hide_some(some, &time))).await
    }

    async fn hide_some(
        &self,
        messages: &[&Received],
        time: &impl Fn(&Message) -> Duration,
    ) -> Result<()> {
        let entries = messages.iter().enumerate().map(|(index, got)| {
            ChangeMessageVisibilityBatchRequestEntry::builder()
                .id(index.to_string())
                .receipt_handle(&got.receipt)
                .visibility_timeout(seconds(time(&got.message)))
                .build()
                .expect("has an ID and a receipt")
        });
        let answer = self
            .client
            .change_message_visibility_batch()
            .queue_url(&self.url)
            .set_entries(Some(entries.collect()))
            .send()
            .await
            .map_err(interface_error)?;
        none_failed(answer.failed())
    }

    async fn delete(&self, messages: &[&Received]) -> Result<()> {
        let calls = messages.chunks(MAX_CALL_MESSAGES);
        all_done(calls.map(|some| self.delete_some(some))).await
    }

    async fn delete_some(&self, messages: &[&Received]) -> Result<()> {
        let entries = messages.iter().enumerate().map(|(index, got)| {
            DeleteMessageBatchRequestEntry::builder()
                .id(index.to_string())
                .receipt_handle(&got.receipt)
                .build()
                .expect("has an ID and a receipt")
        });
        let answer = self
            .client
            .delete_message_batch()
            .queue_url(&self.url)
            .set_entries(Some(entries.collect()))
            .send()
            .await
            .map_err(interface_error)?;
        none_failed(answer.failed())
    }

    /// Stores each dead letter before it deletes the message. A crash between the two gives two dead letters.
    async fn move_to_dead_letters(&self, messages: &[&Received]) -> Result<()> {
        for got in messages {
            self.send_to(&self.dead_letter_url, &got.body).await?;
            self.delete(&[got]).await?;
        }
        Ok(())
    }

    async fn send_to(&self, url: &str, body: &WireBody) -> Result<()> {
        self.client
            .send_message()
            .queue_url(url)
            .message_body(&body.text)
            .set_message_attributes(body.attributes())
            .customize()
            .config_override(without_retries())
            .send()
            .await
            .map(|_| ())
            .map_err(interface_error)
    }

    async fn send_together(&self, bodies: &[(usize, WireBody)]) -> Vec<SendFailure> {
        let entries = bodies.iter().map(|(index, body)| {
            SendMessageBatchRequestEntry::builder()
                .id(index.to_string())
                .message_body(&body.text)
                .set_message_attributes(body.attributes())
                .build()
                .expect("has an ID and a body")
        });
        let answer = self
            .client
            .send_message_batch()
            .queue_url(&self.url)
            .set_entries(Some(entries.collect()))
            .customize()
            .config_override(without_retries())
            .send()
            .await
            .map_err(interface_error);
        let failure = |index, error| SendFailure { index, error };
        match answer {
            Err(error) => bodies
                .iter()
                .map(|(index, _)| failure(*index, error.clone()))
                .collect(),
            Ok(answer) => answer
                .failed()
                .iter()
                .map(|entry| failure(entry.id().parse().expect("our own ID"), entry_error(entry)))
                .collect(),
        }
    }
}

#[async_trait]
impl Queue for SqsQueue {
    async fn send(&self, body: &str) -> Result<()> {
        require_small_body(body)?;
        self.send_to(&self.url, &WireBody::encode(body)).await
    }

    async fn send_batch(&self, bodies: &[String]) -> Result<Vec<SendFailure>> {
        let mut failures = Vec::new();
        let mut calls = Vec::new();
        let mut together = Vec::new();
        let mut bytes = 0;
        for (index, body) in bodies.iter().enumerate() {
            if let Err(error) = require_small_body(body) {
                failures.push(SendFailure { index, error });
                continue;
            }
            let body = WireBody::encode(body);
            if together.len() == MAX_CALL_MESSAGES || bytes + body.size() > MAX_CALL_BYTES {
                calls.push(std::mem::take(&mut together));
                bytes = 0;
            }
            bytes += body.size();
            together.push((index, body));
        }
        if !together.is_empty() {
            calls.push(together);
        }
        for some in calls.chunks(CALLS_AT_ONCE) {
            let answers = join_all(some.iter().map(|bodies| self.send_together(bodies))).await;
            failures.extend(answers.into_iter().flatten());
        }
        Ok(failures)
    }
}

/// Makes every call even if one fails.
async fn all_done(calls: impl Iterator<Item = impl Future<Output = Result<()>>>) -> Result<()> {
    let calls: Vec<_> = calls.collect();
    let mut results = Vec::with_capacity(calls.len());
    let mut calls = stream::iter(calls).buffer_unordered(CALLS_AT_ONCE);
    while let Some(result) = calls.next().await {
        results.push(result);
    }
    results.into_iter().collect()
}

async fn find_url(client: &Client, name: &str) -> Result<String> {
    let found = client.get_queue_url().queue_name(name).send().await;
    found
        .map_err(interface_error)?
        .queue_url
        .ok_or_else(|| permanent(format!("the queue {name} has no address")))
}

fn without_retries() -> aws_sdk_sqs::config::Builder {
    aws_sdk_sqs::Config::builder().retry_config(RetryConfig::disabled())
}

fn require_small_body(body: &str) -> Result<()> {
    if body.len() >= MAX_MESSAGE_BYTES {
        return Err(permanent("message is too large"));
    }
    Ok(())
}

/// Always `Some` for a message from SQS.
fn to_received(message: aws_sdk_sqs::types::Message) -> Option<Received> {
    let attempt = message
        .attributes()?
        .get(&MessageSystemAttributeName::ApproximateReceiveCount)?
        .parse()
        .ok()?;
    let body = WireBody::from_message(&message)?;
    Some(Received {
        message: Message {
            message_id: message.message_id?,
            body: body.decode(),
            attempt,
        },
        receipt: message.receipt_handle?,
        body,
    })
}

fn none_failed(failed: &[BatchResultErrorEntry]) -> Result<()> {
    failed
        .first()
        .map_or(Ok(()), |entry| Err(entry_error(entry)))
}

fn entry_error(entry: &BatchResultErrorEntry) -> InterfaceError {
    let kind = match entry.sender_fault() {
        true => ErrorKind::Permanent,
        false => ErrorKind::Retryable,
    };
    let message = entry.message().unwrap_or("no message");
    InterfaceError::new(kind, format!("SQS answered {}: {message}", entry.code()))
}

fn retry_delay(settings: &QueueSettings, attempt: u32) -> Duration {
    let doublings = attempt.saturating_sub(1).min(30);
    settings
        .first_retry_delay
        .saturating_mul(1 << doublings)
        .min(settings.max_retry_delay)
}

fn seconds(time: Duration) -> i32 {
    i32::try_from(time.min(MAX_INVISIBLE).as_secs()).expect("at most 12 hours")
}

/// SQS counts only roughly, and what was just sent can be missing.
#[async_trait]
impl Work for SqsQueue {
    async fn amount(&self) -> Result<AmountOfWork> {
        let waiting = QueueAttributeName::ApproximateNumberOfMessages;
        let in_work = QueueAttributeName::ApproximateNumberOfMessagesNotVisible;
        let asked = self.client.get_queue_attributes().queue_url(&self.url);
        let asked = asked.attribute_names(waiting.clone());
        let answer = asked.attribute_names(in_work.clone()).send().await;
        let counts = answer.map_err(interface_error)?.attributes;
        let count = |name: &QueueAttributeName| {
            let count = counts.as_ref().and_then(|them| them.get(name));
            let count = count.and_then(|count| count.parse().ok());
            count.ok_or_else(|| permanent(format!("SQS did not say {name}")))
        };
        Ok(AmountOfWork {
            waiting: count(&waiting)?,
            in_work: count(&in_work)?,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn retries_wait_longer_each_time() {
        let waits = [1, 2, 3, 9, 10, 1_000]
            .map(|attempt| seconds(retry_delay(&QueueSettings::default(), attempt)));
        assert_eq!(waits, [1, 2, 4, 256, 300, 300]);
    }
}
