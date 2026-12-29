use async_trait::async_trait;
use siem_contracts::decisions::{Alerting, AlertingCall, AlertingReply, ChannelState, Services};
use siem_contracts::interfaces::Message;
use siem_contracts::{Alert, AlertChannel, InterfaceError};

use crate::channels::{channels, post};
use crate::receipts::{note, who_has};
use crate::{AlertSender, ChannelError};

/// Carries out what the program asks for while it handles one batch.
pub(crate) struct AlertServices<'a> {
    sender: &'a AlertSender,
    messages: &'a [Message],
    current: Option<Current>,
}

/// The alert that was loaded last, and the channels that must have it.
struct Current {
    alert: Alert,
    channels: Vec<AlertChannel>,
}

#[derive(Debug, thiserror::Error)]
enum ServiceError {
    #[error("the message is not an alert: {0}")]
    NotAnAlert(#[source] serde_json::Error),
    #[error("the channel {channel_id} did not get the alert {alert_id}: {error}")]
    NotSent {
        channel_id: String,
        alert_id: String,
        error: ChannelError,
    },
    #[error(transparent)]
    Interface(#[from] InterfaceError),
    #[error("the program asked for a message or a channel that does not exist")]
    Unknown,
}

#[async_trait]
impl Services<Alerting> for AlertServices<'_> {
    async fn answer(&mut self, call: AlertingCall) -> AlertingReply {
        let result = match call {
            AlertingCall::Load { message } => self.load(message).await,
            AlertingCall::Tell { channel } => self.tell(channel).await,
        };
        result.unwrap_or_else(|error| {
            tracing::warn!(%error, "a step of alerting failed");
            match error {
                ServiceError::NotAnAlert(_) => AlertingReply::Unusable,
                _ => AlertingReply::NotDone,
            }
        })
    }
}

impl<'a> AlertServices<'a> {
    pub fn new(sender: &'a AlertSender, messages: &'a [Message]) -> Self {
        Self {
            sender,
            messages,
            current: None,
        }
    }

    async fn load(&mut self, index: u32) -> Result<AlertingReply, ServiceError> {
        self.current = None;
        let message = self.messages.get(index as usize);
        let message = message.ok_or(ServiceError::Unknown)?;
        let alert: Alert = serde_json::from_str(&message.body).map_err(ServiceError::NotAnAlert)?;
        let kv = &*self.sender.kv;
        let mut channels = channels(kv).await?;
        channels.retain(|channel| channel.enabled);
        if channels.is_empty() {
            tracing::warn!(
                alert_id = alert.alert_id.as_str(),
                "no alert channel is enabled"
            );
        }
        let has_alert = who_has(kv, &alert.alert_id, &channels).await?;
        self.current = Some(Current { alert, channels });
        Ok(AlertingReply::Channels(
            has_alert.into_iter().map(channel_state).collect(),
        ))
    }

    async fn tell(&self, channel: u64) -> Result<AlertingReply, ServiceError> {
        let Current { alert, channels } = self.current.as_ref().ok_or(ServiceError::Unknown)?;
        let channel = usize::try_from(channel)
            .ok()
            .and_then(|it| channels.get(it));
        let channel = channel.ok_or(ServiceError::Unknown)?;
        let AlertSender {
            kv,
            secrets,
            webhooks,
            clock,
            ..
        } = self.sender;
        post(channel, alert, &**secrets, &**webhooks)
            .await
            .map_err(|error| ServiceError::NotSent {
                channel_id: channel.channel_id.to_string(),
                alert_id: alert.alert_id.to_string(),
                error,
            })?;
        note(&**kv, &**clock, &alert.alert_id, channel).await?;
        Ok(AlertingReply::Done)
    }
}

fn channel_state(has_alert: bool) -> ChannelState {
    if has_alert {
        ChannelState::HasAlert
    } else {
        ChannelState::Waits
    }
}
