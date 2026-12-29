//! Posts JSON over HTTP. It works the same on every cloud and on one machine.

use std::time::Duration;

use async_trait::async_trait;
use serde_json::Value;
use siem_contracts::interfaces::Webhooks;
use siem_contracts::{ErrorKind, InterfaceError, Result, protected_address};
use ureq::Agent;
use ureq::http::{StatusCode, header};

pub struct HttpWebhooks {
    agent: Agent,
}

impl HttpWebhooks {
    pub fn new(time_limit: Duration) -> Self {
        let config = Agent::config_builder()
            .timeout_global(Some(time_limit))
            .http_status_as_error(false)
            // Following one would send the alert and the credential to an address that nobody chose.
            .max_redirects(0)
            .max_redirects_will_error(false)
            .build();
        Self {
            agent: Agent::new_with_config(config),
        }
    }
}

#[async_trait]
impl Webhooks for HttpWebhooks {
    async fn post(&self, url: &str, authorization: Option<&str>, body: &Value) -> Result<()> {
        let address = protected_address(url)?;
        let mut request = self
            .agent
            .post(address)
            .header(header::CONTENT_TYPE, "application/json");
        if let Some(authorization) = authorization {
            request = request.header(header::AUTHORIZATION, authorization);
        }
        let body = body.to_string();
        let sent = tokio::task::spawn_blocking(move || request.send(body)).await;
        match sent {
            Ok(Ok(response)) => check_status(response.status()),
            Ok(Err(error)) => Err(transport_error(&error)),
            Err(_) => Err(retryable("the request was stopped")),
        }
    }
}

fn check_status(status: StatusCode) -> Result<()> {
    if status.is_success() {
        return Ok(());
    }
    let may_pass = status.is_server_error()
        || status == StatusCode::TOO_MANY_REQUESTS
        || status == StatusCode::REQUEST_TIMEOUT;
    let kind = if may_pass {
        ErrorKind::Retryable
    } else {
        ErrorKind::Permanent
    };
    let message = format!("the webhook answered with status {}", status.as_u16());
    Err(InterfaceError::new(kind, message))
}

/// The text of the error itself could hold the address, which is a secret.
fn transport_error(error: &ureq::Error) -> InterfaceError {
    retryable(match error {
        ureq::Error::Timeout(_) => "the webhook did not answer in time",
        ureq::Error::HostNotFound => "the host of the webhook was not found",
        ureq::Error::ConnectionFailed | ureq::Error::Io(_) => "no connection to the webhook",
        ureq::Error::Tls(_) | ureq::Error::Rustls(_) => "no secure connection to the webhook",
        _ => "the request to the webhook failed",
    })
}

fn retryable(message: &str) -> InterfaceError {
    InterfaceError::new(ErrorKind::Retryable, message)
}
