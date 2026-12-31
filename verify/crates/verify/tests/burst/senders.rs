use std::sync::atomic::{AtomicU32, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use local_pipeline::LOCAL_CREDENTIAL;
use serde_json::{Value, json};
use siem_contracts::SystemClock;
use siem_contracts::Timestamp;
use siem_contracts::interfaces::Clock;

const SENDERS: usize = 64;

#[derive(Clone, Copy, Debug)]
pub enum Logs {
    /// No counting rule of the starter rules is about them.
    Cloudtrail,
    /// The counting rules have to look at their windows.
    Syslog,
}

impl Logs {
    pub fn named(source_id: &str) -> Self {
        match source_id {
            "cloudtrail" => Self::Cloudtrail,
            "syslog" => Self::Syslog,
            other => panic!("there are no made-up logs of {other}"),
        }
    }

    fn source_id(self) -> &'static str {
        match self {
            Self::Cloudtrail => "cloudtrail",
            Self::Syslog => "syslog",
        }
    }

    fn file(self, request: u32, events: u32) -> String {
        match self {
            Self::Cloudtrail => cloudtrail_file(request, events),
            Self::Syslog => syslog_file(request, events),
        }
    }
}

#[derive(Clone, Copy, Debug)]
pub struct Burst {
    pub logs: Logs,
    pub events_per_second: u32,
    pub events_per_request: u32,
    pub seconds: u32,
}

impl Burst {
    pub fn requests(self) -> u32 {
        self.events_per_second * self.seconds / self.events_per_request
    }

    fn is_due(self, request: u32) -> Duration {
        let event = f64::from(request) * f64::from(self.events_per_request);
        Duration::from_secs_f64(event / f64::from(self.events_per_second))
    }
}

/// All times count from the start of the burst.
pub struct Acknowledged {
    pub record_id: String,
    pub due: Duration,
    pub answered: Duration,
}

#[derive(Default)]
pub struct Sent {
    pub acknowledged: Vec<Acknowledged>,
    pub refused: u32,
}

/// Each request has its time and does not wait for the ones before, as long as a sender is free. The time that a request
/// waits for a sender counts too, so a slow endpoint cannot look fast.
pub fn send_burst(address: &str, burst: Burst, started: Instant) -> Sent {
    let next = AtomicU32::new(0);
    let agent = ureq::Agent::new_with_defaults();
    thread::scope(|scope| {
        let senders: Vec<_> = (0..SENDERS)
            .map(|_| scope.spawn(|| send_until_done(&agent, address, burst, started, &next)))
            .collect();
        let mut all = Sent::default();
        for sender in senders {
            let sent = sender.join().unwrap();
            all.acknowledged.extend(sent.acknowledged);
            all.refused += sent.refused;
        }
        all
    })
}

fn send_until_done(
    agent: &ureq::Agent,
    address: &str,
    burst: Burst,
    started: Instant,
    next: &AtomicU32,
) -> Sent {
    let mut sent = Sent::default();
    loop {
        let request = next.fetch_add(1, Ordering::Relaxed);
        if request >= burst.requests() {
            return sent;
        }
        let body = burst.logs.file(request, burst.events_per_request);
        let due = burst.is_due(request);
        thread::sleep(due.saturating_sub(started.elapsed()));
        let answer = agent
            .post(format!("{address}/v1/logs/{}", burst.logs.source_id()))
            .header("authorization", format!("Bearer {LOCAL_CREDENTIAL}"))
            .send(&body)
            .and_then(|mut response| response.body_mut().read_to_string());
        match answer {
            Ok(answer) => {
                let answer: Value = serde_json::from_str(&answer).unwrap();
                sent.acknowledged.push(Acknowledged {
                    record_id: answer["record_id"].as_str().unwrap().to_owned(),
                    due,
                    answered: started.elapsed(),
                });
            }
            Err(_) => sent.refused += 1,
        }
    }
}

/// Like the files that AWS delivers, with the logs of many people.
fn cloudtrail_file(request: u32, events: u32) -> String {
    let now = SystemClock.now();
    let records: Vec<Value> = (0..events)
        .map(|event| cloudtrail_record(request * events + event, &now))
        .collect();
    json!({ "Records": records }).to_string()
}

/// One of a hundred is refused.
fn cloudtrail_record(number: u32, now: &Timestamp) -> Value {
    let user = format!("user-{}", number % 997);
    let operations = [
        "DescribeInstances",
        "GetObject",
        "ListBuckets",
        "AssumeRole",
    ];
    let mut record = json!({
        "eventVersion": "1.09",
        "userIdentity": {
            "type": "IAMUser",
            "principalId": format!("AIDA{user}"),
            "arn": format!("arn:aws:iam::123456789012:user/{user}"),
            "accountId": "123456789012",
            "userName": user,
        },
        "eventTime": now,
        "eventSource": "ec2.amazonaws.com",
        "eventName": operations[number as usize % operations.len()],
        "awsRegion": "us-east-1",
        "sourceIPAddress": format!("198.51.{}.{}", number / 250 % 100, number % 250),
        "userAgent": "aws-cli/2.17.0",
        "requestParameters": { "maxResults": 50 },
        "requestID": format!("request-{number}"),
        "eventID": format!("event-{number}"),
        "readOnly": true,
        "eventType": "AwsApiCall",
        "recipientAccountId": "123456789012",
    });
    if number.is_multiple_of(100) {
        record["errorCode"] = json!("AccessDenied");
    }
    record
}

/// One of a hundred lines is a failed login, from many addresses.
fn syslog_file(request: u32, events: u32) -> String {
    let now = SystemClock.now();
    let lines = (0..events).map(|event| {
        let number = request * events + event;
        let start = format!("<38>1 {} web-{}", now.as_str(), number % 50);
        if number.is_multiple_of(100) {
            let address = format!("198.51.{}.{}", number / 25_000 % 100, number / 100 % 250);
            format!(
                "{start} sshd 4021 - - Failed password for deploy from {address} port 51000 ssh2"
            )
        } else {
            format!("{start} nginx 77 - - 10.0.0.9 \"GET /item/{number} HTTP/1.1\" 200")
        }
    });
    lines.collect::<Vec<_>>().join("\n")
}
