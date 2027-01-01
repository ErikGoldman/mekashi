use parsers::{ParsedEvent, Parser, STARTER_PARSERS, StarterParser, install_starter_parsers};
use serde_json::{Value, json};
use siem_contracts::own_logs::is_own_source;
use siem_contracts::{Event, RawObjectRef};

use crate::stores::{Stores, golden, golden_json, record};

#[tokio::test]
async fn starter_parsers_give_exactly_the_golden_events() {
    let is_outside = |it: &&StarterParser| !is_own_source(&it.source_id.parse().unwrap());
    for starter in STARTER_PARSERS.iter().filter(is_outside) {
        let source = starter.source_id;
        let stores = Stores::new().await;
        install_starter_parsers(&*stores.kv).await.unwrap();
        let reference: RawObjectRef = golden_json(&format!("{source}/raw_object_ref.json"));
        let stored = golden(&format!("{source}/raw_object.zst"));
        stores.announce_stored(&reference, &stored).await;
        stores.run_worker().await;

        let output = stores.output().await;
        assert_eq!(output.failures, [], "{source}");
        let expected: Vec<Event> = golden_json(&format!("{source}/events.json"));
        assert_eq!(output.events.len(), expected.len(), "{source}");
        for (event, expected) in output.events.iter().zip(&expected) {
            assert_eq!(event, expected, "{source}");
        }
    }
}

fn parse(source: &str, body: &str) -> Result<Vec<ParsedEvent>, String> {
    let starter = STARTER_PARSERS.iter().find(|s| s.source_id == source);
    let parser = Parser::compile(starter.unwrap().program).unwrap();
    parser.parse(&record(source, "r", body.as_bytes()))
}

fn only_event(source: &str, body: &str) -> (String, Value, Value) {
    let mut events = parse(source, body).unwrap();
    assert_eq!(events.len(), 1);
    let event = events.remove(0);
    (
        event.event_time.to_string(),
        serde_json::to_value(event.ocsf).unwrap(),
        Value::Object(event.unmapped),
    )
}

/// The record arrived on 2026-01-15.
#[test]
fn an_old_syslog_line_gets_its_year_from_the_time_of_arrival() {
    for (line, time) in [
        (
            "<38>Jan 15 11:59:58 web sshd[7]: hello",
            "2026-01-15T11:59:58.000Z",
        ),
        (
            "<38>Dec 31 23:59:58 web sshd[7]: hello",
            "2025-12-31T23:59:58.000Z",
        ),
    ] {
        assert_eq!(only_event("syslog", line).0, time);
    }
}

#[test]
fn syslog_keeps_what_has_no_ocsf_attribute() {
    let line = r#"<13>1 2026-01-15T10:00:00Z web app 7 ID1 [ex@1 key="v"] text"#;
    let (_, ocsf, unmapped) = only_event("syslog", line);
    assert_eq!(ocsf["message"], "text");
    assert_eq!(unmapped["msg_id"], "ID1");
    assert_eq!(unmapped["ex@1"], json!({"key": "v"}));
}

#[test]
fn cloudtrail_shows_failures_and_the_role_behind_a_session() {
    let body = json!({"Records": [{
        "eventTime": "2026-01-15T10:00:00Z",
        "eventName": "DeleteTrail",
        "eventSource": "cloudtrail.amazonaws.com",
        "sourceIPAddress": "config.amazonaws.com",
        "errorCode": "AccessDenied",
        "userIdentity": {
            "type": "AssumedRole",
            "sessionContext": {"sessionIssuer": {"userName": "deploy-role"}},
        },
    }]});
    let (_, ocsf, unmapped) = only_event("cloudtrail", &body.to_string());
    assert_eq!(ocsf["status_id"], 2);
    assert_eq!(ocsf["activity_id"], 4);
    assert_eq!(ocsf["api"]["response"]["error"], "AccessDenied");
    assert_eq!(ocsf["actor"]["user"]["name"], "deploy-role");
    let issuer = &unmapped["userIdentity"]["sessionContext"]["sessionIssuer"];
    assert_eq!(issuer["userName"], "deploy-role");
}

#[test]
fn google_events_of_other_applications_are_kept_as_general_events() {
    let body = json!({"items": [{
        "id": {"time": "2026-01-15T10:00:00Z", "applicationName": "drive"},
        "ownerDomain": "example.com",
        "actor": {"email": "bob@example.com"},
        "events": [{"name": "download"}],
    }]});
    let (_, ocsf, unmapped) = only_event("google_workspace", &body.to_string());
    assert_eq!(ocsf["class_uid"], 0);
    assert_eq!(ocsf["actor"]["user"]["name"], "bob@example.com");
    assert_eq!(
        unmapped,
        json!({"ownerDomain": "example.com", "name": "download"})
    );
}

#[test]
fn starter_parsers_refuse_what_they_do_not_understand() {
    for (source, body) in [
        ("syslog", "no syslog at all"),
        ("syslog", "\n\n"),
        (
            "syslog",
            "<38>1 2026-01-15T12:00:00Z web sshd 1 - - fine\nnot fine",
        ),
        ("cloudtrail", "{"),
        ("cloudtrail", "{}"),
        ("cloudtrail", r#"{"Records": []}"#),
        ("cloudtrail", r#"{"Records": [{"eventName": "NoTime"}]}"#),
        (
            "google_workspace",
            r#"{"items": [{"events": [{"name": "no time"}]}]}"#,
        ),
        ("google_workspace", "[]"),
    ] {
        assert!(parse(source, body).is_err(), "{source}: {body}");
    }
}

/// A 16 MiB body must not take minutes.
#[test]
fn many_lines_take_time_in_proportion() {
    let line = "<38>1 2026-01-15T12:00:00Z web sshd 1 - - Accepted password for a from 192.0.2.1 port 1 ssh2\n";
    let events = parse("syslog", &line.repeat(20_000)).unwrap();
    assert_eq!(events.len(), 20_000);
}

const TIME: &str = "2026-01-15T10:00:00.000Z";

#[test]
fn an_audit_log_says_who_changed_what() {
    for (action, activity) in [("create", 1), ("update", 3), ("delete", 4)] {
        let body = json!({
            "time": TIME, "kind": "setting_change", "user": "alex", "what": "account",
            "action": action, "old_value": { "role": "analyst" }, "new_value": { "role": "admin" },
        });
        let (time, ocsf, unmapped) = only_event("mekashi_audit", &body.to_string());
        assert_eq!(time, TIME);
        assert_eq!(ocsf["class_uid"], 3004);
        assert_eq!(ocsf["activity_id"], activity);
        assert_eq!(ocsf["type_uid"], 300_400 + activity);
        assert_eq!(ocsf["message"], format!("alex: {action} account"));
        assert_eq!(ocsf["actor"]["user"]["name"], "alex");
        assert_eq!(ocsf["entity"]["data"], body["old_value"]);
        assert_eq!(ocsf["entity_result"]["data"], body["new_value"]);
        assert_eq!(unmapped, json!({ "kind": "setting_change" }));
    }
}

#[test]
fn an_audit_log_says_who_came_in() {
    for (kind, user, is_success, type_uid, message) in [
        ("sign_in", json!("alex"), true, 300_201, "alex signed in"),
        (
            "sign_in",
            json!(null),
            false,
            300_201,
            "Somebody failed to sign in",
        ),
        ("sign_out", json!("alex"), true, 300_202, "alex signed out"),
    ] {
        let body = json!({
            "time": TIME, "kind": kind, "user": user, "is_success": is_success, "provider": "password",
        });
        let (_, ocsf, unmapped) = only_event("mekashi_audit", &body.to_string());
        assert_eq!(ocsf["type_uid"], type_uid);
        assert_eq!(ocsf["status_id"], if is_success { 1 } else { 2 });
        assert_eq!(ocsf["message"], message);
        assert_eq!(ocsf["user"]["name"], user);
        assert_eq!(unmapped["provider"], "password");
    }
}

#[test]
fn an_alarm_is_an_event_with_everything_that_was_said() {
    let body = json!({
        "time": TIME, "kind": "alarm", "component": "detect", "message": "too many", "left_out": 7,
    });
    let (time, ocsf, unmapped) = only_event("mekashi_system", &body.to_string());
    assert_eq!(time, TIME);
    assert_eq!(ocsf["message"], "too many");
    assert_eq!(ocsf["severity_id"], 4);
    let expected = json!({ "kind": "alarm", "component": "detect", "left_out": 7 });
    assert_eq!(unmapped, expected);
}
