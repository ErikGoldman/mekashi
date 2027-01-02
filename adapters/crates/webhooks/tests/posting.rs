use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::Router;
use axum::http::{HeaderMap, StatusCode, header};
use axum::routing::{get, post};
use serde_json::{Value, json};
use siem_contracts::ErrorKind;
use siem_contracts::interfaces::Webhooks;
use tokio::net::TcpListener;
use webhooks::HttpWebhooks;

type Received = Arc<Mutex<Vec<(Option<String>, Value)>>>;

/// Answers with the status in the path and keeps what it got.
async fn receiver() -> (String, Received) {
    let received = Received::default();
    let kept = received.clone();
    let status =
        async move |path: axum::extract::Path<u16>, headers: HeaderMap, body: axum::Json<Value>| {
            let authorization = headers.get(header::AUTHORIZATION);
            let authorization = authorization.map(|it| it.to_str().unwrap().to_owned());
            kept.lock().unwrap().push((authorization, body.0));
            let location = [(header::LOCATION, "/200")];
            (StatusCode::from_u16(path.0).unwrap(), location)
        };
    let slow = async || tokio::time::sleep(Duration::from_secs(60)).await;
    let router = Router::new()
        .route("/{status}", post(status))
        .route("/slow", post(slow));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, router).await });
    (address, received)
}

fn client() -> HttpWebhooks {
    HttpWebhooks::new(Duration::from_millis(500))
}

#[tokio::test]
async fn the_body_and_the_credential_arrive() {
    let (address, received) = receiver().await;
    let body = json!({ "text": "a \"quoted\" title" });
    let url = format!("{address}/204");
    client().post(&url, None, &body).await.unwrap();
    client().post(&url, Some("Bearer x"), &body).await.unwrap();
    let expected = [(None, body.clone()), (Some("Bearer x".to_owned()), body)];
    assert_eq!(*received.lock().unwrap(), expected);
}

#[tokio::test]
async fn only_an_accepted_body_is_a_success() {
    let (address, received) = receiver().await;
    for (status, kind) in [
        (302, ErrorKind::Permanent),
        (307, ErrorKind::Permanent),
        (404, ErrorKind::Permanent),
        (429, ErrorKind::Retryable),
        (500, ErrorKind::Retryable),
    ] {
        let url = format!("{address}/{status}");
        let error = client().post(&url, None, &json!({})).await.unwrap_err();
        assert_eq!(error.kind, kind, "{status}");
    }
    assert_eq!(received.lock().unwrap().len(), 5, "a redirect was followed");
}

#[tokio::test]
async fn no_error_names_the_address() {
    let (address, _) = receiver().await;
    let unused = {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        listener.local_addr().unwrap()
    };
    for (url, kind) in [
        (format!("{address}/slow?secret"), ErrorKind::Retryable),
        (format!("http://{unused}/secret"), ErrorKind::Retryable),
        ("http://example.com/secret".into(), ErrorKind::Permanent),
        (
            "http://127.0.0.1.example.com/secret".into(),
            ErrorKind::Permanent,
        ),
        ("file:///secret".into(), ErrorKind::Permanent),
        ("secret".into(), ErrorKind::Permanent),
        ("not a secret".into(), ErrorKind::Permanent),
    ] {
        let error = client().post(&url, None, &json!({})).await.unwrap_err();
        assert_eq!(error.kind, kind, "{url}");
        let text = format!("{error} {error:?}");
        assert!(!text.contains("secret"), "{text}");
    }
}

#[tokio::test]
async fn a_receiver_is_there_only_if_it_answers_well() {
    let status = async |path: axum::extract::Path<u16>| StatusCode::from_u16(path.0).unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = format!("http://{}", listener.local_addr().unwrap());
    let router = Router::new().route("/{status}", get(status));
    let receiver = tokio::spawn(async move { axum::serve(listener, router).await });
    client().is_there(&format!("{address}/200")).await.unwrap();
    for status in [302, 404, 500, 503] {
        let url = format!("{address}/{status}");
        client().is_there(&url).await.unwrap_err();
    }
    receiver.abort();
    let _ = receiver.await;
    client()
        .is_there(&format!("{address}/200"))
        .await
        .unwrap_err();
}
