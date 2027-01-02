//! Posts JSON over HTTP, and asks whether a receiver is there. It works the same on every cloud and on one machine.

use std::time::Duration;

use async_trait::async_trait;
use serde_json::Value;
use siem_contracts::interfaces::Webhooks;
use siem_contracts::{ErrorKind, InterfaceError, Result, protected_address};
use ureq::http::{Response, StatusCode, header};
use ureq::{Agent, Body};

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
        check_answer(move || request.send(body)).await
    }

    async fn is_there(&self, url: &str) -> Result<()> {
        let request = self.agent.get(protected_address(url)?);
        check_answer(move || request.call()).await
    }
}

async fn check_answer(
    ask: impl FnOnce() -> std::result::Result<Response<Body>, ureq::Error> + Send + 'static,
) -> Result<()> {
    match tokio::task::spawn_blocking(ask).await {
        Ok(Ok(response)) => check_status(response.status()),
        Ok(Err(error)) => Err(transport_error(&error)),
        Err(_) => Err(retryable("the request was stopped")),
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
