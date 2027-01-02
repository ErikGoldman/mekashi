use std::sync::Mutex;

use async_trait::async_trait;
use serde_json::Value;

use super::Faults;
use crate::Result;
use crate::interfaces::Webhooks;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Posted {
    pub url: String,
    pub authorization: Option<String>,
    pub body: Value,
}

/// Receivers that accept everything.
#[derive(Default)]
pub struct MemoryWebhooks {
    pub faults: Faults,
    posted: Mutex<Vec<Posted>>,
}

impl MemoryWebhooks {
    pub fn posted(&self) -> Vec<Posted> {
        self.posted.lock().unwrap().clone()
    }
}

#[async_trait]
impl Webhooks for MemoryWebhooks {
    async fn post(&self, url: &str, authorization: Option<&str>, body: &Value) -> Result<()> {
        let work = async {
            self.posted.lock().unwrap().push(Posted {
                url: url.to_owned(),
                authorization: authorization.map(str::to_owned),
                body: body.clone(),
            });
            Ok(())
        };
        self.faults.around("webhooks.post", work).await
    }

    async fn is_there(&self, _: &str) -> Result<()> {
        let work = async { Ok(()) };
        self.faults.around("webhooks.is_there", work).await
    }
}
