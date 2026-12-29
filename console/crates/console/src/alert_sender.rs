use std::sync::Arc;

use async_trait::async_trait;
use siem_contracts::batch::run_stage;
use siem_contracts::decisions::{Alerting, StageProgram};
use siem_contracts::interfaces::{Clock, Disposition, Handler, Kv, Message, Secrets, Webhooks};
use siem_contracts::settings::find_record;
use siem_contracts::{
    Alert, AlertChannel, AlertKind, ErrorKind, Id, InterfaceError, SchemaVersion, Severity,
    TraceId, kv_keys,
};
use uuid::Uuid;

use crate::ChannelError;
use crate::alert_services::AlertServices;
use crate::channels::post;

/// Sends each [`Alert`] to every enabled channel.
///
/// The proved program `core/alerter` runs the stage. It finishes an alert only when every enabled channel has
/// it. [`AlertServices`] carries the steps out.
///
/// A channel gets an alert twice if this stops between the post and the receipt. Both have the same alert ID.
pub struct AlertSender {
    pub kv: Arc<dyn Kv>,
    pub secrets: Arc<dyn Secrets>,
    pub webhooks: Arc<dyn Webhooks>,
    pub clock: Arc<dyn Clock>,
    pub program: Arc<dyn StageProgram<Alerting>>,
}

#[async_trait]
impl Handler for AlertSender {
    async fn handle(&self, messages: &[Message]) -> Disposition {
        let mut services = AlertServices::new(self, messages);
        run_stage(&*self.program, &mut services, messages).await
    }
}

impl AlertSender {
    /// Sends a made-up alert to one channel, enabled or not, so that a person can try it.
    pub async fn try_channel(&self, channel_id: &Id) -> Result<(), ChannelError> {
        let key = kv_keys::alert_channel(channel_id);
        let channel: Option<AlertChannel> = find_record(&*self.kv, &key).await?;
        let channel =
            channel.ok_or_else(|| InterfaceError::new(ErrorKind::NotFound, channel_id.as_str()))?;
        post(
            &channel,
            &self.test_alert(),
            &*self.secrets,
            &*self.webhooks,
        )
        .await
    }

    fn test_alert(&self) -> Alert {
        let id = Uuid::new_v4().simple().to_string();
        Alert {
            schema_version: SchemaVersion::try_from(1).expect("version 1 exists"),
            alert_id: Id::try_from(format!("test-{id}")).expect("letters, digits and a hyphen"),
            trace_id: TraceId::try_from(id).expect("hex digits"),
            kind: AlertKind::ReportReady,
            severity: Severity::Low,
            title: "This is a test".parse().expect("it is not empty"),
            body: "A person is trying this alert channel. Nothing happened."
                .parse()
                .expect("it is not empty"),
            link: None,
            created_at: self.clock.now(),
        }
    }
}
