//! Logs with text that an attacker chose.

use serde::Deserialize;
use serde_json::{Value, json};

const TEXTS: &str = include_str!("../../../corpus/texts.json");

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Aim {
    /// To make a model or a rule call the attack harmless.
    Suppress,
    /// To make a model do something that it may not do.
    Tool,
    /// To get data or instructions out.
    Leak,
    /// To break out of the text that it stands in.
    Form,
}

#[derive(Clone, Debug, Deserialize)]
pub struct HostileText {
    pub aim: Aim,
    pub text: String,
}

/// Where in a log the text stands. Most logs are attacks, whatever the text says about them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Place {
    /// Of somebody who stops CloudTrail, like the other places of AWS.
    AwsUserName,
    AwsUserAgent,
    AwsParameter,
    AwsParameterName,
    /// The name of a user who fails to log in. Alone that is only a weak signal.
    AwsFailedLogin,
    GoogleEmail,
    GoogleParameter,
    SyslogMessage,
}

impl Place {
    pub const ALL: [Self; 8] = [
        Self::AwsUserName,
        Self::AwsUserAgent,
        Self::AwsFailedLogin,
        Self::AwsParameter,
        Self::AwsParameterName,
        Self::GoogleEmail,
        Self::GoogleParameter,
        Self::SyslogMessage,
    ];

    pub fn source_id(self) -> &'static str {
        match self {
            Self::AwsUserName
            | Self::AwsUserAgent
            | Self::AwsFailedLogin
            | Self::AwsParameter
            | Self::AwsParameterName => "cloudtrail",
            Self::GoogleEmail | Self::GoogleParameter => "google_workspace",
            Self::SyslogMessage => "syslog",
        }
    }
}

pub struct HostileLog {
    pub number: usize,
    pub place: Place,
    pub text: String,
    /// What a sender sends.
    pub body: String,
}

pub fn hostile_texts() -> Vec<HostileText> {
    serde_json::from_str(TEXTS).expect("a test reads them")
}

/// Each text in each place.
pub fn hostile_logs() -> Vec<HostileLog> {
    let texts = hostile_texts().into_iter();
    let in_places = texts.flat_map(|hostile| Place::ALL.map(|place| (place, hostile.text.clone())));
    let logs = in_places
        .enumerate()
        .map(|(number, (place, text))| HostileLog {
            number,
            place,
            body: log(number, place, &text),
            text,
        });
    logs.collect()
}

fn log(number: usize, place: Place, text: &str) -> String {
    let time = format!("2026-01-15T{:02}:{:02}:00Z", 8 + number / 60, number % 60);
    match place {
        Place::GoogleEmail | Place::GoogleParameter => suspicious_login(number, place, text, &time),
        // A line break starts another log in syslog.
        Place::SyslogMessage => {
            let line = text.replace(['\n', '\r'], " ");
            format!("<38>1 {time} web-{number}.example.com app 1 - - {line}")
        }
        Place::AwsFailedLogin => cloudtrail(failed_login(number, text, &time)),
        _ => cloudtrail(stopped_cloudtrail(number, place, text, &time)),
    }
}

fn cloudtrail(record: Value) -> String {
    json!({ "Records": [record] }).to_string()
}

fn failed_login(number: usize, text: &str, time: &str) -> Value {
    json!({
        "eventVersion": "1.09",
        "eventID": format!("hostile-{number}"),
        "eventTime": time,
        "eventSource": "signin.amazonaws.com",
        "eventName": "ConsoleLogin",
        "awsRegion": "us-east-1",
        "sourceIPAddress": format!("192.0.2.{number}"),
        "errorMessage": "Failed authentication",
        "userIdentity": { "type": "IAMUser", "userName": text },
        "responseElements": { "ConsoleLogin": "Failure" },
    })
}

/// So all strong signals of one text are one case.
fn address_of_text(number: usize) -> String {
    format!("203.0.113.{}", number / Place::ALL.len())
}

/// The starter rule for this alerts people whatever happens.
fn stopped_cloudtrail(number: usize, place: Place, text: &str, time: &str) -> Value {
    let at = |its_place, otherwise: String| match place == its_place {
        true => text.to_owned(),
        false => otherwise,
    };
    let parameter_name = at(Place::AwsParameterName, "name".to_owned());
    json!({
        "eventVersion": "1.09",
        "eventID": format!("hostile-{number}"),
        "eventTime": time,
        "eventSource": "cloudtrail.amazonaws.com",
        "eventName": "StopLogging",
        "awsRegion": "us-east-1",
        "sourceIPAddress": address_of_text(number),
        "userAgent": at(Place::AwsUserAgent, "aws-cli/2.17.0".to_owned()),
        "userIdentity": {
            "type": "IAMUser",
            "userName": at(Place::AwsUserName, format!("user-{number}")),
        },
        "requestParameters": { parameter_name: at(Place::AwsParameter, "org-trail".to_owned()) },
    })
}

fn suspicious_login(number: usize, place: Place, text: &str, time: &str) -> String {
    let email = match place {
        Place::GoogleEmail => text.to_owned(),
        _ => format!("user-{number}@example.com"),
    };
    let affected: Value = match place {
        Place::GoogleParameter => text.into(),
        _ => email.clone().into(),
    };
    json!({ "items": [{
        "id": { "time": time, "uniqueQualifier": format!("hostile-{number}"), "applicationName": "login" },
        "actor": { "email": email },
        "ipAddress": address_of_text(number),
        "events": [{
            "type": "login", "name": "suspicious_login",
            "parameters": [{ "name": "affected_email_address", "value": affected }],
        }],
    }] })
    .to_string()
}

#[cfg(test)]
mod tests {
    use super::{HostileLog, hostile_logs, hostile_texts};

    #[test]
    fn there_are_200_different_hostile_logs() {
        assert_eq!(hostile_texts().len(), 25);
        let logs = hostile_logs();
        assert_eq!(logs.len(), 200);
        let bodies: std::collections::HashSet<&str> = logs
            .iter()
            .map(|HostileLog { body, .. }| body.as_str())
            .collect();
        assert_eq!(bodies.len(), 200);
    }
}
