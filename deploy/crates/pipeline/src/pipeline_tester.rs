use std::sync::Arc;
use std::time::Duration;

use ingest::IS_RUNNING;
use serde::Serialize;
use serde_json::json;
use siem_contracts::interfaces::{Clock, Kv, Secrets, Webhooks};
use siem_contracts::progress::{do_others_send, progress_of};
use siem_contracts::settings::save_record;
use siem_contracts::test_log::{TEST_CREDENTIAL, TestState, test_source};
use siem_contracts::{ErrorKind, InterfaceError, Result, Timestamp, kv_keys};

pub const TEST_INTERVAL: Duration = Duration::from_secs(60);

/// Sends a test log through the public address, like any sender. But while nobody else sends anything it only asks whether the
/// endpoint is there. Otherwise all stages would stay awake for the test alone.
pub struct PipelineTester {
    pub kv: Arc<dyn Kv>,
    pub clock: Arc<dyn Clock>,
    pub webhooks: Arc<dyn Webhooks>,
    pub secrets: Arc<dyn Secrets>,
    /// Where senders find the system, such as `https://logs.example.com`.
    pub address: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct TestReport {
    /// How long a log takes, or has taken already if it has not arrived. None if none was on its way.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub delay_seconds: Option<i64>,
    pub is_entrance_open: bool,
}

impl PipelineTester {
    /// Something must call it once in each [`TEST_INTERVAL`].
    pub async fn test(&self) -> Result<TestReport> {
        let now = self.clock.now();
        let mut state = TestState::read(&*self.kv).await?;
        let progress = progress_of(&*self.kv, &[test_source()]).await?;
        let delay_ms = state.see_arrivals(&progress[0], &now)?;

        // After a failure only a real log shows that logs come in again.
        let is_real = state.did_last_try_fail || self.do_others_send(&now).await?;
        let tried = match is_real {
            true => self.send_log(&now).await,
            false => self.ask_endpoint().await,
        };
        if let Err(error) = &tried {
            tracing::warn!(%error, is_real, "the public address did not work");
        }
        if is_real && tried.is_ok() {
            state.waiting_since.get_or_insert(now.clone());
        }
        state.see_entrance(tried.is_ok(), &now)?;
        save_record(&*self.kv, &kv_keys::test_state(), &state).await?;
        Ok(TestReport {
            delay_seconds: delay_ms.map(|delay_ms| delay_ms / 1000),
            is_entrance_open: tried.is_ok(),
        })
    }

    async fn do_others_send(&self, now: &Timestamp) -> Result<bool> {
        let interval = i64::try_from(TEST_INTERVAL.as_millis()).expect("a minute");
        let since = now
            .unix_ms()
            .and_then(|now| Timestamp::from_unix_ms(now - interval))
            .map_err(|error| InterfaceError::new(ErrorKind::Permanent, error.to_string()))?;
        do_others_send(&*self.kv, &test_source(), &since).await
    }

    async fn send_log(&self, now: &Timestamp) -> Result<()> {
        let credential = self.secrets.get(TEST_CREDENTIAL).await?;
        let url = format!("{}/v1/logs/{}", self.address, test_source().as_str());
        let authorization = format!("Bearer {credential}");
        let body = json!({ "sent_at": now });
        let sent = self.webhooks.post(&url, Some(&authorization), &body);
        sent.await
    }

    async fn ask_endpoint(&self) -> Result<()> {
        let url = format!("{}{IS_RUNNING}", self.address);
        self.webhooks.is_there(&url).await
    }
}
