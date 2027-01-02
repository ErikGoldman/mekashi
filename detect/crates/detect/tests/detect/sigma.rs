use detect::{NotImported, Rule, read_sigma_rule};
use serde_json::{Value, json};
use siem_contracts::Event;

use crate::signals::{golden_cloudtrail, golden_events};

fn rule(detection: &str) -> String {
    let detection = detection.replace('\n', "\n  ");
    format!(
        "title: A test\nid: 5b2ee3a1-0a4e-4b4f-9e2f-000000000001\nlevel: medium\nlogsource:\n  \
         product: aws\n  service: cloudtrail\ndetection:\n  {detection}\n"
    )
}

/// The operations of the golden events that the rule finds.
fn found(detection: &str) -> Vec<String> {
    let rule =
        read_sigma_rule(&rule(detection)).unwrap_or_else(|error| panic!("{detection}: {error}"));
    let events = golden_cloudtrail().into_iter();
    let found = events.filter(|event| rule.is_completed_by(event));
    found
        .map(|event| {
            ocsf(&event)["api"]["operation"]
                .as_str()
                .unwrap()
                .to_owned()
        })
        .collect()
}

fn ocsf(event: &Event) -> Value {
    serde_json::to_value(&event.ocsf).unwrap()
}

const DESCRIBE: &str = "DescribeInstances";
const STOP: &str = "StopLogging";
const LOGIN: &str = "ConsoleLogin";

#[test]
fn a_sigma_rule_finds_what_it_describes() {
    for (detection, expected) in [
        ("s:\n  eventName: stoplogging\ncondition: s", vec![STOP]),
        (
            "s:\n  eventName: [StopLogging, ConsoleLogin]\ncondition: s",
            vec![STOP, LOGIN],
        ),
        ("s:\n  eventName: '*Log*'\ncondition: s", vec![STOP, LOGIN]),
        (
            "s:\n  eventName|contains: log\ncondition: s",
            vec![STOP, LOGIN],
        ),
        (
            "s:\n  eventName|contains|all: [log, stop]\ncondition: s",
            vec![STOP],
        ),
        (
            "s:\n  eventName|startswith: De\ncondition: s",
            vec![DESCRIBE],
        ),
        (
            "s:\n  eventName|endswith: [ING, ces]\ncondition: s",
            vec![DESCRIBE, STOP],
        ),
        ("s:\n  readOnly: true\ncondition: s", vec![DESCRIBE]),
        ("s:\n  readOnly: 'false'\ncondition: s", vec![STOP, LOGIN]),
        (
            "s:\n  requestParameters.maxResults: 50\ncondition: s",
            vec![DESCRIBE],
        ),
        ("s:\n  requestParameters: null\ncondition: s", vec![LOGIN]),
        (
            "s:\n  requestParameters|exists: true\ncondition: s",
            vec![DESCRIBE, STOP],
        ),
        (
            "s:\n  requestParameters|exists: false\ncondition: s",
            vec![LOGIN],
        ),
        (
            "s:\n  eventName|all: ['*Log*', '*ing']\ncondition: s",
            vec![STOP],
        ),
        // The parser calls the root user so, and puts the user of a login elsewhere than others.
        (
            "s:\n  userIdentity.userName: root\ncondition: s",
            vec![LOGIN],
        ),
        (
            "a:\n  eventName: StopLogging\n_b:\n  eventName: ConsoleLogin\ncondition: 1 of them",
            vec![STOP],
        ),
        // Two fields must both fit, but one of two maps is enough.
        (
            "s:\n  readOnly: false\n  userIdentity.type: Root\ncondition: s",
            vec![LOGIN],
        ),
        (
            "s:\n  - readOnly: true\n  - userIdentity.type: Root\ncondition: s",
            vec![DESCRIBE, LOGIN],
        ),
        // The parser puts the user of a login elsewhere.
        (
            "s:\n  userIdentity.type: [Root, IAMUser]\ncondition: s",
            vec![DESCRIBE, STOP, LOGIN],
        ),
        (
            "s:\n  userIdentity.type: Root\ncondition: not s",
            vec![DESCRIBE, STOP],
        ),
        (
            "s:\n  errorCode: null\ncondition: s",
            vec![DESCRIBE, STOP, LOGIN],
        ),
    ] {
        assert_eq!(found(detection), expected, "{detection}");
    }
}

#[test]
fn a_condition_joins_the_searches() {
    let searches = "a:\n  eventName: DescribeInstances\nb:\n  eventName: StopLogging\nb_2:\n  eventName: ConsoleLogin\n\
                    _all:\n  eventName: '*'";
    for (condition, expected) in [
        ("a or b", vec![DESCRIBE, STOP]),
        ("a and b", vec![]),
        ("not a and not b", vec![LOGIN]),
        // `and` binds more closely than `or`.
        ("a or b and b_2", vec![DESCRIBE]),
        ("(a or b) and b", vec![STOP]),
        ("not (a or b)", vec![LOGIN]),
        ("NOT a AND NOT b", vec![LOGIN]),
        ("1 of b*", vec![STOP, LOGIN]),
        ("any of b*", vec![STOP, LOGIN]),
        ("all of b*", vec![]),
        ("_all and not 1 of b*", vec![DESCRIBE]),
        ("1 of them", vec![DESCRIBE, STOP, LOGIN]),
        ("all of them", vec![]),
    ] {
        let detection = format!("{searches}\ncondition: {condition}");
        assert_eq!(found(&detection), expected, "{condition}");
    }
}

#[test]
fn a_rule_that_cannot_be_taken_over_as_a_whole_is_refused() {
    let search = "s:\n  eventName: x\n";
    for (detection, reason) in [
        (
            "s:\n  eventName|re: 'a.*'\ncondition: s".to_owned(),
            "the modifier `re`",
        ),
        (
            "s:\n  sourceIPAddress|cidr: 10.0.0.0/8\ncondition: s".to_owned(),
            "the modifier `cidr`",
        ),
        (
            "s:\n  eventName|contains|cased: x\ncondition: s".to_owned(),
            "the modifiers of",
        ),
        (
            "s:\n  eventName|exists: maybe\ncondition: s".to_owned(),
            "without yes or no",
        ),
        (
            "s:\n  - some words\ncondition: s".to_owned(),
            "words that can stand anywhere",
        ),
        (
            "s:\n  eventName: []\ncondition: s".to_owned(),
            "an empty list",
        ),
        ("s: {}\ncondition: s".to_owned(), "an empty list"),
        (
            "s:\n  eventTime: x\ncondition: s".to_owned(),
            "the field `eventTime`",
        ),
        (
            "s:\n  userIdentity|exists: true\ncondition: s".to_owned(),
            "the field `userIdentity`",
        ),
        ("s:\n  'a b': x\ncondition: s".to_owned(), "the field `a b`"),
        (
            format!("{search}timeframe: 5m\ncondition: s"),
            "a time frame",
        ),
        (format!("{search}condition: [s, s]"), "several conditions"),
        (
            format!("{search}condition: s | count() > 5"),
            "nothing can follow before `|`",
        ),
        (format!("{search}condition: t"), "there is no search `t`"),
        (
            format!("{search}condition: 2 of s"),
            "`2 of` is not supported",
        ),
        (
            format!("{search}condition: 1 of t*"),
            "no search has a name",
        ),
        (format!("{search}condition: (s"), "a bracket is not closed"),
        (format!("{search}condition: s and"), "it ends too early"),
        (format!("{search}condition: ''"), "it ends too early"),
        (
            format!("{search}condition: {}s", "(".repeat(5_000)),
            "nested too deeply",
        ),
        (
            format!("{search}condition: {}s", "not ".repeat(5_000)),
            "nested too deeply",
        ),
        (search.to_owned(), "it is missing"),
    ] {
        let error = read_sigma_rule(&rule(&detection)).expect_err(&detection);
        assert!(error.to_string().contains(reason), "{detection}: {error}");
    }
}

#[test]
fn a_rule_needs_a_level_and_known_logs() {
    let good = rule("s:\n  eventName: x\ncondition: s");
    assert!(read_sigma_rule(&good).is_ok());
    let without_level = good.replace("level: medium\n", "");
    assert!(matches!(
        read_sigma_rule(&without_level),
        Err(NotImported::NoLevel)
    ));
    let of_windows = good.replace("product: aws", "product: windows");
    let error = read_sigma_rule(&of_windows).unwrap_err().to_string();
    assert!(
        error.ends_with("product windows, service cloudtrail"),
        "{error}"
    );
    let too_long = format!("{good}# {}", "x".repeat(64_000));
    assert!(matches!(
        read_sigma_rule(&too_long),
        Err(NotImported::TooLarge)
    ));
    for text in ["", "a: [", "- a", "title: only a title"] {
        assert!(
            matches!(read_sigma_rule(text), Err(NotImported::Form(_))),
            "{text}"
        );
    }
}

#[test]
fn a_rule_without_an_id_keeps_the_same_one() {
    let text = rule("s:\n  eventName: x\ncondition: s");
    let with_id = read_sigma_rule(&text).unwrap();
    assert_eq!(
        with_id.rule_id.as_str(),
        "sigma_5b2ee3a1-0a4e-4b4f-9e2f-000000000001"
    );
    let text = text.replace("id: 5b2ee3a1-0a4e-4b4f-9e2f-000000000001\n", "");
    let without = read_sigma_rule(&text).unwrap();
    let changed = read_sigma_rule(&text.replace("eventName: x", "eventName: y")).unwrap();
    assert_eq!(without.rule_id, changed.rule_id);
    assert_ne!(without.rule_id, with_id.rule_id);
}

/// Every value in the golden logs must be where a translated rule looks for it.
#[test]
fn every_field_of_a_log_is_found_under_its_own_name() {
    let raw = [
        include_str!("../../../../../contracts/fixtures/golden/cloudtrail/raw/0.json"),
        include_str!("../../../../../contracts/fixtures/golden/cloudtrail/raw/1.json"),
    ];
    let logs = raw.iter().flat_map(|text| {
        let mut file: Value = serde_json::from_str(text).unwrap();
        serde_json::from_value::<Vec<Value>>(file["Records"].take()).unwrap()
    });
    let logs: Vec<Value> = logs.collect();
    let events = golden_cloudtrail();
    assert_eq!(logs.len(), events.len());
    let mut looked_at = 0;
    for (log, event) in logs.iter().zip(&events) {
        let mut fields = Vec::new();
        leaves(log, "", &mut fields);
        for (field, value) in fields {
            if field == "eventTime" {
                continue;
            }
            let detection = json!({ "s": { field.as_str(): value }, "condition": "s" });
            let sigma = json!({
                "title": "t", "level": "low", "detection": detection,
                "logsource": { "product": "aws", "service": "cloudtrail" },
            });
            let rule: Rule = read_sigma_rule(&sigma.to_string()).unwrap();
            assert!(rule.is_completed_by(event), "{field} {value}");
            looked_at += 1;
        }
    }
    assert!(looked_at > 50, "{looked_at}");
}

fn leaves(value: &Value, path: &str, found: &mut Vec<(String, Value)>) {
    match value {
        Value::Object(fields) => {
            for (name, value) in fields {
                let path = if path.is_empty() {
                    name.clone()
                } else {
                    format!("{path}.{name}")
                };
                leaves(value, &path, found);
            }
        }
        value => found.push((path.to_owned(), value.clone())),
    }
}

#[test]
fn a_rule_can_ask_for_a_field_to_be_missing() {
    for (exists, expected) in [(true, 2), (false, 1)] {
        let mut rule = read_sigma_rule(&rule("s:\n  eventName: x\ncondition: s")).unwrap();
        let condition = json!({ "fields": { "unmapped.requestParameters": { "exists": exists } } });
        rule.completes = serde_json::from_value(condition).unwrap();
        let events = golden_cloudtrail();
        let found = events.iter().filter(|event| rule.is_completed_by(event));
        assert_eq!(found.count(), expected);
    }
}

/// Which of the events a rule for these logs finds.
fn finds(product: &str, service: &str, detection: &str, events: &[Event]) -> Vec<usize> {
    let text = rule(detection)
        .replace("product: aws", &format!("product: {product}"))
        .replace("service: cloudtrail", &format!("service: {service}"));
    let rule = read_sigma_rule(&text).unwrap_or_else(|error| panic!("{detection}: {error}"));
    let found = events.iter().enumerate();
    let found = found.filter(|(_, event)| rule.is_completed_by(event));
    found.map(|(place, _)| place).collect()
}

/// Two logins, one of them failed, and a warning.
#[test]
fn a_rule_for_google_finds_what_it_describes() {
    let events = golden_events("google_workspace");
    for (detection, expected) in [
        ("s:\n  eventName: login_failure\ncondition: s", vec![1]),
        ("s:\n  eventName: login_*\ncondition: s", vec![0, 1]),
        (
            "s:\n  actor.email: bob@example.com\ncondition: s",
            vec![0, 1, 2],
        ),
        ("s:\n  ipAddress: 192.0.2.44\ncondition: s", vec![0]),
        (
            "s:\n  parameters.login_type: google_password\ncondition: s",
            vec![0, 1],
        ),
        // The value is there, but not under this name.
        (
            "s:\n  parameters.login_failure_type: google_password\ncondition: s",
            vec![],
        ),
        (
            "s:\n  parameters.login_challenge_method: security_key\ncondition: s",
            vec![0],
        ),
        (
            "s:\n  parameters.login_failure_type|exists: true\ncondition: s",
            vec![1],
        ),
        (
            "s:\n  parameters.login_failure_type: null\ncondition: s",
            vec![0, 2],
        ),
    ] {
        let found = |service| finds("gcp", service, detection, &events);
        assert_eq!(found("google_workspace"), expected, "{detection}");
        assert_eq!(found("google_workspace.login"), expected, "{detection}");
        assert_eq!(found("google_workspace.admin"), [0; 0], "{detection}");
    }
}

/// A line of cron, five failed logins and one that worked.
#[test]
fn a_rule_for_linux_finds_what_it_describes() {
    let events = golden_events("syslog");
    for (service, detection, expected) in [
        (
            "sshd",
            "s:\n  message|startswith: Accepted\ncondition: s",
            vec![6],
        ),
        (
            "sshd",
            "s:\n  user: deploy\n  src_port: 51007\ncondition: s",
            vec![6],
        ),
        ("auth", "s: [accepted, hourly]\ncondition: s", vec![6]),
        ("syslog", "s: [accepted, hourly]\ncondition: s", vec![0, 6]),
        ("cron", "s: ['*']\ncondition: s", vec![0]),
        ("sudo", "s: ['*']\ncondition: s", vec![]),
        (
            "syslog",
            "s:\n  program: cron\ncondition: not s",
            vec![1, 2, 3, 4, 5, 6],
        ),
    ] {
        assert_eq!(
            finds("linux", service, detection, &events),
            expected,
            "{detection}"
        );
    }
}

/// It would never find anything, and nobody would notice.
#[test]
fn a_field_that_these_logs_do_not_have_is_refused() {
    for (product, service, field) in [
        ("gcp", "google_workspace.admin", "eventService"),
        ("gcp", "google_workspace", "new_value"),
        ("gcp", "google_workspace", "parameters"),
        ("linux", "syslog", "CommandLine"),
    ] {
        let text = rule(&format!("s:\n  {field}: x\ncondition: s"))
            .replace("product: aws", &format!("product: {product}"))
            .replace("service: cloudtrail", &format!("service: {service}"));
        let error = read_sigma_rule(&text).expect_err(field).to_string();
        assert!(error.ends_with(&format!("the field `{field}`")), "{error}");
    }
}

const COUNTING: &str = "
title: Many refusals
id: many
level: medium
correlation:
  type: event_count
  rules: [refused]
  group-by: [sourceIPAddress, userIdentity.arn]
  timespan: 1h
  condition:
    gte: 20
---
title: A refusal
id: one
name: refused
logsource:
  product: aws
  service: cloudtrail
detection:
  s:
    errorCode: AccessDenied
  condition: s
";

#[test]
fn a_correlation_counts_the_events_of_its_rule() {
    let rule = read_sigma_rule(COUNTING).unwrap();
    assert_eq!(rule.rule_id.as_str(), "sigma_many");
    assert_eq!(rule.title.as_str(), "Many refusals");
    assert_eq!(rule.window_seconds.get(), 3600);
    let after = rule.after.unwrap();
    assert_eq!(after.at_least.get(), 19);
    assert_eq!(after.counts, rule.completes);
    let same = json!([["src_endpoint.ip"], ["user.uid_alt", "actor.user.uid_alt"]]);
    assert_eq!(json!(after.same), same);

    for (from, to, seconds, at_least) in [
        ("gte: 20", "gt: 20", 3600, 20),
        ("1h", "90m", 5400, 19),
        ("1h", "1d", 86_400, 19),
        ("[refused]", "[one]", 3600, 19),
    ] {
        let rule = read_sigma_rule(&COUNTING.replace(from, to)).unwrap();
        assert_eq!(rule.window_seconds.get(), seconds, "{to}");
        assert_eq!(rule.after.unwrap().at_least.get(), at_least, "{to}");
    }
    let (correlation, search) = COUNTING.split_once("---").unwrap();
    let other_way_round = format!("{search}---{correlation}");
    let rule = read_sigma_rule(&other_way_round).unwrap();
    assert_eq!(rule.title.as_str(), "Many refusals");
}

#[test]
fn a_correlation_that_cannot_be_taken_over_as_a_whole_is_refused() {
    let search = COUNTING.split_once("---").unwrap().1;
    for (from, to, reason) in [
        ("event_count", "value_count", "type `value_count`"),
        ("[refused]", "[refused, one]", "several rules"),
        ("[refused]", "[other]", "about `other`"),
        ("1h", "1w", "`1w` is not a time span"),
        ("1h", "0m", "`0m` is not a time span"),
        ("1h", "h", "`h` is not a time span"),
        ("1h", "''", "`` is not a time span"),
        ("1h", "25h", "more than a day"),
        ("1h", "4294967295d", "more than a day"),
        ("gte: 20", "gte: 1", "fewer than two"),
        ("gte: 20", "gte: 0", "fewer than two"),
        ("gte: 20", "lt: 20", "`gte` or `gt`"),
        ("gte: 20", "gte: 20\n    lte: 30", "`gte` or `gt`"),
        ("gte: 20", "gte: 20\n  aliases: {}", "`aliases`"),
        ("gte: 20", "gte: 20\n  generate: true", "`generate`"),
        ("gte: 20", "gte: 20\ngenerate: true", "`generate`"),
        ("gte: 20", "gte: 20\n  other: true", "unknown field `other`"),
        ("sourceIPAddress", "eventTime", "the field `eventTime`"),
        ("level: medium\n", "", "needs a level"),
        ("---", "---\ntitle: x\n---", "several rules"),
        (search, "", "nothing to look for"),
    ] {
        assert!(COUNTING.contains(from), "{from}");
        let error = read_sigma_rule(&COUNTING.replacen(from, to, 1)).expect_err(to);
        assert!(error.to_string().contains(reason), "{to}: {error}");
    }
}
