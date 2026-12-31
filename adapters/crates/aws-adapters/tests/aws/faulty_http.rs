use std::sync::Arc;

use aws_smithy_runtime_api::client::http::{
    HttpClient, HttpConnector, HttpConnectorFuture, HttpConnectorSettings, SharedHttpClient,
    SharedHttpConnector,
};
use aws_smithy_runtime_api::client::orchestrator::{HttpRequest, HttpResponse};
use aws_smithy_runtime_api::client::result::ConnectorError;
use aws_smithy_runtime_api::client::runtime_components::RuntimeComponents;
use aws_smithy_types::body::SdkBody;
use siem_contracts::ErrorKind;
use siem_contracts::testing::FaultTiming;
use std::collections::VecDeque;
use std::sync::Mutex;

#[derive(Clone, Copy, Debug)]
struct Fault {
    request: &'static str,
    kind: ErrorKind,
    timing: FaultTiming,
}

/// Sends the requests of the adapters. When a fault is planned, AWS refuses one, or its answer gets lost.
#[derive(Clone, Debug)]
pub struct FaultyHttp {
    client: SharedHttpClient,
    planned: Arc<Mutex<VecDeque<Fault>>>,
}

impl FaultyHttp {
    pub fn new() -> Self {
        Self {
            client: aws_smithy_http_client::Builder::new().build_http(),
            planned: Arc::default(),
        }
    }

    pub fn fail_next(&self, operation: &str, kind: ErrorKind, timing: FaultTiming) {
        let request = match operation {
            "blob.put_new" => "PutObject",
            "queue.send" => "SendMessage",
            "kv.put_if_absent" | "kv.compare_and_set" => "PutItem",
            "secrets.get" => "GetSecretValue",
            _ => panic!("cannot inject a fault into {operation}"),
        };
        self.planned.lock().unwrap().push_back(Fault {
            request,
            kind,
            timing,
        });
    }

    fn fault_for(&self, request: &HttpRequest) -> Option<Fault> {
        let name = request_name(request)?;
        let mut planned = self.planned.lock().unwrap();
        let position = planned.iter().position(|fault| fault.request == name)?;
        planned.remove(position)
    }
}

fn request_name(request: &HttpRequest) -> Option<&str> {
    match request.headers().get("x-amz-target") {
        Some(target) => target.split_once('.').map(|(_, name)| name),
        None => (request.method() == "PUT").then_some("PutObject"),
    }
}

impl HttpClient for FaultyHttp {
    fn http_connector(
        &self,
        settings: &HttpConnectorSettings,
        components: &RuntimeComponents,
    ) -> SharedHttpConnector {
        SharedHttpConnector::new(FaultyConnector {
            http: self.clone(),
            connector: self.client.http_connector(settings, components),
        })
    }
}

#[derive(Debug)]
struct FaultyConnector {
    http: FaultyHttp,
    connector: SharedHttpConnector,
}

impl HttpConnector for FaultyConnector {
    fn call(&self, request: HttpRequest) -> HttpConnectorFuture {
        let Some(fault) = self.http.fault_for(&request) else {
            return self.connector.call(request);
        };
        if let FaultTiming::Before = fault.timing {
            return HttpConnectorFuture::ready(Ok(refusal(fault)));
        }
        let arrives = self.connector.call(request);
        HttpConnectorFuture::new(async move {
            arrives.await?;
            Err(ConnectorError::timeout("the answer got lost".into()))
        })
    }
}

/// What AWS sends when it does nothing.
fn refusal(fault: Fault) -> HttpResponse {
    let (status, body) = match (fault.request, fault.kind) {
        ("PutObject", ErrorKind::Retryable) => {
            (503, "<Error><Code>SlowDown</Code></Error>".to_owned())
        }
        (_, ErrorKind::Retryable) => (400, r#"{"__type": "ThrottlingException"}"#.to_owned()),
        (_, ErrorKind::Denied) => (400, r#"{"__type": "AccessDeniedException"}"#.to_owned()),
        (request, kind) => panic!("no scenario refuses {request} with {kind}"),
    };
    HttpResponse::new(status.try_into().unwrap(), SdkBody::from(body))
}
