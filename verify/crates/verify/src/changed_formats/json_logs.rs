//! CloudTrail and Google Workspace send a JSON object with a list of records.

use std::iter;

use serde_json::{Map, Value, json};

use super::times::{AS_BEFORE, DAY, NEW_TIMES, TimeFormat};
use super::{ChangedFormat, ChangedLog, LOGS_OF_EACH, solution};

struct JsonSource {
    source_id: &'static str,
    list_name: &'static str,
    time_path: &'static str,
    record: fn(usize) -> Value,
    /// VRL that sets `is_old`.
    is_old: &'static str,
    new_names: [Names; 2],
}

/// Which field moves where.
struct Names {
    name: &'static str,
    moves: &'static [(&'static str, &'static str)],
}

const SAME_NAMES: Names = Names {
    name: "the same names",
    moves: &[],
};

struct Wrapping {
    name: &'static str,
    /// Gets the name of the list and the records.
    write: fn(&str, Vec<Value>) -> String,
    /// VRL that gives the list of records. `LIST` stands for the name of the list.
    read: &'static str,
}

const WRAPPINGS: [Wrapping; 6] = [
    Wrapping {
        name: "the same list",
        write: |list, records| in_object(list, records).to_string(),
        read: "array!(object!(parse_json!(string!(.body))).LIST)",
    },
    Wrapping {
        name: "another list name",
        write: |_, records| in_object("entries", records).to_string(),
        read: "array!(object!(parse_json!(string!(.body))).entries)",
    },
    Wrapping {
        name: "a bare list",
        write: |_, records| Value::from(records).to_string(),
        read: "array!(parse_json!(string!(.body)))",
    },
    Wrapping {
        name: "JSON lines",
        write: |_, records| {
            let lines: Vec<String> = records.iter().map(Value::to_string).collect();
            lines.join("\n")
        },
        read: r#"map_values(split(string!(.body), "\n")) -> |line| { parse_json!(line) }"#,
    },
    Wrapping {
        name: "a deeper list",
        write: |_, records| {
            json!({ "version": "2", "payload": { "count": records.len(), "events": records } })
                .to_string()
        },
        read: "{
  # \"count\" and \"version\" are about the message and not about an event.
  array!(object!(parse_json!(string!(.body))).payload.events)
}",
    },
    Wrapping {
        name: "records as text",
        write: |_, records| {
            let entries = (1..).zip(records).map(|(number, record)| {
                json!({ "id": format!("log-{number}"), "message": record.to_string() })
            });
            json!({ "logEvents": entries.collect::<Vec<_>>() }).to_string()
        },
        // The ID of an entry has only words that are in the program too, and a number.
        read: "map_values(array!(object!(parse_json!(string!(.body))).logEvents)) -> |entry| { \
               parse_json!(string!(object!(entry).message)) }",
    },
];

fn in_object(list: &str, records: Vec<Value>) -> Value {
    Value::Object(Map::from_iter([(list.to_owned(), records.into())]))
}

const CLOUDTRAIL: JsonSource = JsonSource {
    source_id: "cloudtrail",
    list_name: "Records",
    time_path: "eventTime",
    record: cloudtrail_record,
    is_old: r#"body, error = parse_json(string!(.body))
is_old = error == null && is_string(body.Records[0].eventName) && ends_with(to_string(body.Records[0].eventTime) ?? "", "Z")"#,
    new_names: [
        Names {
            name: "snake case",
            moves: &[
                ("eventName", "event_name"),
                ("eventSource", "event_source"),
                ("eventTime", "event_time"),
                ("sourceIPAddress", "source_ip_address"),
                ("userIdentity", "user_identity"),
                ("awsRegion", "aws_region"),
                ("eventID", "event_id"),
            ],
        },
        Names {
            name: "nested names",
            moves: &[
                ("eventName", "event.name"),
                ("eventSource", "event.provider"),
                ("eventTime", "event.created"),
                ("eventID", "event.id"),
                ("sourceIPAddress", "source.ip"),
                ("userAgent", "source.agent"),
            ],
        },
    ],
};

const GOOGLE_WORKSPACE: JsonSource = JsonSource {
    source_id: "google_workspace",
    list_name: "items",
    time_path: "id.time",
    record: google_record,
    is_old: r#"body, error = parse_json(string!(.body))
is_old = error == null && is_array(body.items[0].events) && ends_with(to_string(body.items[0].id.time) ?? "", "Z")"#,
    new_names: [
        Names {
            name: "snake case",
            moves: &[
                ("id.time", "id.event_time"),
                ("id.uniqueQualifier", "id.unique_qualifier"),
                ("id.applicationName", "id.application_name"),
                ("id.customerId", "id.customer_id"),
                ("actor.profileId", "actor.profile_id"),
                ("ipAddress", "ip_address"),
            ],
        },
        Names {
            name: "flat names",
            moves: &[
                ("id.time", "timestamp"),
                ("id.uniqueQualifier", "uid"),
                ("id.applicationName", "application"),
                ("id.customerId", "customer"),
                ("actor.email", "user"),
                ("actor.profileId", "user_id"),
                ("ipAddress", "client_ip"),
                ("events", "activities"),
            ],
        },
    ],
};

pub fn changed_cloudtrail() -> Vec<ChangedFormat> {
    CLOUDTRAIL.changed()
}

pub fn changed_google_workspace() -> Vec<ChangedFormat> {
    GOOGLE_WORKSPACE.changed()
}

impl JsonSource {
    fn changed(&self) -> Vec<ChangedFormat> {
        let mut formats = Vec::new();
        for wrapping in &WRAPPINGS {
            for names in iter::once(&SAME_NAMES).chain(&self.new_names) {
                // With the last kind of time there would be more JSON formats than all others.
                for time in iter::once(&AS_BEFORE).chain(&NEW_TIMES[..3]) {
                    formats.push(self.format(wrapping, names, time));
                }
            }
        }
        // The first one changes nothing.
        formats.remove(0);
        formats
    }

    fn format(&self, wrapping: &Wrapping, names: &Names, time: &TimeFormat) -> ChangedFormat {
        let changed_log = |number: usize| {
            let records = self.records(number);
            let changed = records.iter().map(|it| self.change(it, names, time));
            ChangedLog {
                body: (wrapping.write)(self.list_name, changed.collect()),
                before: in_object(self.list_name, records).to_string(),
                keeps_milliseconds: time.keeps_milliseconds,
            }
        };
        let undo = self.undo(wrapping, names, time);
        ChangedFormat {
            name: format!(
                "{}: {}, {}, {}",
                self.source_id, wrapping.name, names.name, time.name
            ),
            source_id: self.source_id,
            old_log: in_object(self.list_name, self.records(0)).to_string(),
            changed_logs: (1..=LOGS_OF_EACH).map(changed_log).collect(),
            solution: solution(self.source_id, self.is_old, &undo),
        }
    }

    fn records(&self, log: usize) -> Vec<Value> {
        vec![(self.record)(2 * log), (self.record)(2 * log + 1)]
    }

    fn change(&self, record: &Value, names: &Names, time: &TimeFormat) -> Value {
        let mut record = record.clone();
        let old_time = take(&mut record, self.time_path);
        let old_time = old_time.as_str().expect("each record has a time");
        put(&mut record, self.time_path, (time.write)(old_time));
        for (from, to) in names.moves {
            let value = take(&mut record, from);
            put(&mut record, to, value);
        }
        record
    }

    fn undo(&self, wrapping: &Wrapping, names: &Names, time: &TimeFormat) -> String {
        let read = wrapping.read.replace("LIST", self.list_name);
        let moves = names.moves.iter();
        let moves: String = moves
            .map(|(from, to)| format!("  record.{from} = del(record.{to})\n"))
            .collect();
        let (list, time_path, read_time) = (self.list_name, self.time_path, time.read);
        format!(
            r#"records = map_values({read}) -> |record| {{
  record = object!(record)
{moves}  time = record.{time_path}
  record.{time_path} = format_timestamp!({read_time}, "%Y-%m-%dT%H:%M:%S%.3fZ")
  record
}}
.body = encode_json({{ "{list}": records }})"#
        )
    }
}

/// Leaves no empty object behind.
fn take(record: &mut Value, path: &str) -> Value {
    let Some((parent, name)) = path.split_once('.') else {
        let fields = record.as_object_mut().expect("records are objects");
        return fields.remove(path).unwrap_or_else(|| panic!("no {path}"));
    };
    let value = take(&mut record[parent], name);
    if record[parent].as_object().is_some_and(Map::is_empty) {
        take(record, parent);
    }
    value
}

fn put(record: &mut Value, path: &str, value: Value) {
    match path.split_once('.') {
        None => record[path] = value,
        Some((parent, name)) => put(&mut record[parent], name, value),
    }
}

/// Failed logins and calls take turns.
fn cloudtrail_record(number: usize) -> Value {
    let user = format!("person-{number}");
    let mut record = json!({
        "eventVersion": "1.09",
        "userIdentity": {
            "type": "IAMUser",
            "principalId": format!("AIDAEXAMPLE{number}"),
            "arn": format!("arn:aws:iam::123456789012:user/{user}"),
            "accountId": "123456789012",
            "userName": user,
        },
        "eventTime": format!("{DAY}10:{number:02}:07.250Z"),
        "awsRegion": "eu-west-1",
        "sourceIPAddress": format!("198.51.100.{number}"),
        "eventID": format!("event-{number}"),
        "recipientAccountId": "123456789012",
    });
    let rest = match number % 2 {
        0 => json!({
            "eventSource": "signin.amazonaws.com",
            "eventName": "ConsoleLogin",
            "userAgent": "Mozilla/5.0",
            "errorMessage": "Failed authentication",
            "responseElements": { "ConsoleLogin": "Failure" },
            "additionalEventData": { "MFAUsed": "No" },
        }),
        _ => json!({
            "eventSource": "s3.amazonaws.com",
            "eventName": "DeleteBucket",
            "userAgent": "aws-cli/2.17.0",
            "readOnly": false,
            "requestParameters": { "bucketName": format!("bucket-{number}") },
        }),
    };
    let rest = rest.as_object().expect("it is an object").clone();
    record
        .as_object_mut()
        .expect("it is an object")
        .extend(rest);
    record
}

fn google_record(number: usize) -> Value {
    let event = match number % 2 {
        0 => json!({
            "type": "login",
            "name": "login_failure",
            "parameters": [{ "name": "login_type", "value": format!("password-{number}") }],
        }),
        _ => json!({ "type": "login", "name": "login_success", "parameters": [] }),
    };
    json!({
        "id": {
            "time": format!("{DAY}11:{number:02}:12.500Z"),
            "uniqueQualifier": format!("-10{number}"),
            "applicationName": "login",
            "customerId": "C00example",
        },
        "actor": {
            "email": format!("person-{number}@example.com"),
            "profileId": format!("profile-{number}"),
        },
        "ipAddress": format!("203.0.113.{number}"),
        "events": [event],
    })
}
