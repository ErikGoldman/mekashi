//! Writes logs as the three systems do.

use serde_json::{Value, json};

use super::{Cast, Log};

/// The records of one incident, in the order of their times.
pub(super) struct Logs {
    day: &'static str,
    cloudtrail: Vec<(String, Value)>,
    google: Vec<(String, Value)>,
    syslog: Vec<(String, String)>,
}

pub(super) enum Identity<'a> {
    User(&'a str),
    /// With the key that the role was given.
    Role(&'a str, &'a str),
    Root,
}

pub(super) struct Call<'a> {
    pub who: Identity<'a>,
    pub ip: &'a str,
    pub service: &'a str,
    pub name: &'a str,
    pub request: Value,
    pub response: Value,
}

impl Logs {
    /// Begins with normal work that looks a little like each root cause.
    pub fn with_normal_work(cast: &Cast) -> Self {
        let mut logs = Self {
            day: cast.day,
            cloudtrail: Vec::new(),
            google: Vec::new(),
            syslog: Vec::new(),
        };
        logs.normal_work();
        logs
    }

    fn normal_work(&mut self) {
        for (time, user, ip) in [
            ("00:12:09", "olga", "10.0.1.31"),
            ("00:48:51", "kenji", "10.0.1.32"),
            ("01:20:33", "ruth", "10.0.1.33"),
        ] {
            self.aws(
                time,
                Call {
                    who: Identity::User(user),
                    ip,
                    service: "ec2",
                    name: "DescribeInstances",
                    request: json!({ "maxResults": 50 }),
                    response: Value::Null,
                },
            );
            self.google(time, user, ip, "login", "login_success", &[]);
            self.ssh(time, "tools.example.com", "Accepted publickey", user, ip);
        }
        self.aws(
            "00:30:00",
            new_key("olga", "10.0.1.31", "olga", "AKIAEXAMPLE0AA0"),
        );
        self.aws(
            "00:40:00",
            role_taken("kenji", "10.0.1.32", "AKIAEXAMPLE0BB0", "weekly-review"),
        );
        self.aws(
            "00:44:00",
            password_step("ruth", "10.0.1.33", "PasswordRecoveryRequested"),
        );
        self.google(
            "00:52:00",
            "ruth",
            "10.0.1.33",
            "login",
            "login_failure",
            &[],
        );
        let app = [
            ("app_name", "Team Calendar"),
            ("scope", "calendar.readonly"),
        ];
        self.google("00:55:00", "kenji", "10.0.1.32", "token", "authorize", &app);
        self.line(
            "00:05:00",
            "tools.example.com",
            "dhclient",
            "bound to 10.0.1.90 -- renewal in 1800 seconds.",
        );
        self.line(
            "00:06:00",
            "tools.example.com",
            "cron",
            "(root) CMD (/opt/jobs/clean-tmp.sh)",
        );
        self.sudo(
            "00:20:00",
            "tools.example.com",
            "olga",
            "/usr/sbin/useradd kenji",
        );
        self.sudo(
            "00:25:00",
            "tools.example.com",
            "ruth",
            "/bin/cat /var/log/dpkg.log",
        );
        self.line(
            "00:33:00",
            "tools.example.com",
            "nginx",
            "10.0.1.33 \"GET /search?q=holidays HTTP/1.1\" 200",
        );
    }

    pub fn aws(&mut self, time: &str, call: Call<'_>) {
        let identity = match call.who {
            Identity::User(name) => json!({
                "type": "IAMUser", "accountId": "123456789012", "userName": name,
                "arn": format!("arn:aws:iam::123456789012:user/{name}"),
            }),
            Identity::Role(name, key) => json!({
                "type": "AssumedRole", "accountId": "123456789012", "accessKeyId": key,
                "arn": format!("arn:aws:sts::123456789012:assumed-role/{name}/session"),
                "sessionContext": { "sessionIssuer": { "type": "Role", "userName": name } },
            }),
            Identity::Root => json!({
                "type": "Root", "accountId": "123456789012", "arn": "arn:aws:iam::123456789012:root",
            }),
        };
        let number = self.cloudtrail.len();
        let record = json!({
            "eventVersion": "1.09",
            "userIdentity": identity,
            "eventTime": format!("{}T{time}Z", self.day),
            "eventSource": format!("{}.amazonaws.com", call.service),
            "eventName": call.name,
            "awsRegion": "us-east-1",
            "sourceIPAddress": call.ip,
            "userAgent": "aws-cli/2.17.0",
            "requestParameters": call.request,
            "responseElements": call.response,
            "eventID": format!("0e1f0000-0000-4000-8000-{number:012}"),
            "recipientAccountId": "123456789012",
        });
        self.cloudtrail.push((time.to_owned(), record));
    }

    /// With a key that only this call shows.
    pub fn aws_with_key(&mut self, time: &str, key: &str, call: Call<'_>) {
        self.aws(time, call);
        let (_, record) = self.cloudtrail.last_mut().expect("it was just added");
        record["userIdentity"]["accessKeyId"] = key.into();
    }

    pub fn root_login(&mut self, time: &str, ip: &str) {
        self.aws(
            time,
            Call {
                who: Identity::Root,
                ip,
                service: "signin",
                name: "ConsoleLogin",
                request: Value::Null,
                response: json!({ "ConsoleLogin": "Success" }),
            },
        );
        let (_, record) = self.cloudtrail.last_mut().expect("it was just added");
        record["additionalEventData"] = json!({ "MFAUsed": "No" });
    }

    pub fn google(
        &mut self,
        time: &str,
        user: &str,
        ip: &str,
        application: &str,
        name: &str,
        parameters: &[(&str, &str)],
    ) {
        let parameters = parameters.iter();
        let parameters = parameters.map(|(name, value)| json!({ "name": name, "value": value }));
        let number = self.google.len();
        let item = json!({
            "id": {
                "time": format!("{}T{time}.000Z", self.day),
                "uniqueQualifier": format!("-{}", 1_000_000 + number),
                "applicationName": application,
                "customerId": "C00example",
            },
            "actor": { "email": format!("{user}@example.com") },
            "ipAddress": ip,
            "events": [{ "type": application, "name": name, "parameters": parameters.collect::<Vec<_>>() }],
        });
        self.google.push((time.to_owned(), item));
    }

    pub fn line(&mut self, time: &str, host: &str, app: &str, message: &str) {
        let line = format!(
            "<38>1 {}T{time}.000Z {host} {app} 4021 - - {message}",
            self.day
        );
        self.syslog.push((time.to_owned(), line));
    }

    /// `how` is such as "Failed password".
    pub fn ssh(&mut self, time: &str, host: &str, how: &str, user: &str, ip: &str) {
        let message = format!("{how} for {user} from {ip} port 51000 ssh2");
        self.line(time, host, "sshd", &message);
    }

    pub fn sudo(&mut self, time: &str, host: &str, user: &str, command: &str) {
        let message = format!("{user} : TTY=pts/0 ; PWD=/ ; USER=root ; COMMAND={command}");
        self.line(time, host, "sudo", &message);
    }

    /// Enough failures for the rule, and then a login that works.
    pub fn ssh_login_after_failures(&mut self, minute: &str, host: &str, user: &str, ip: &str) {
        for second in 10..17 {
            self.ssh(
                &format!("{minute}:{second}"),
                host,
                "Failed password",
                user,
                ip,
            );
        }
        self.ssh(&format!("{minute}:40"), host, "Accepted password", user, ip);
    }

    pub fn finish(mut self) -> Vec<Log> {
        self.cloudtrail.sort_by(|a, b| a.0.cmp(&b.0));
        self.google.sort_by(|a, b| a.0.cmp(&b.0));
        self.syslog.sort_by(|a, b| a.0.cmp(&b.0));
        let records: Vec<Value> = self.cloudtrail.into_iter().map(|it| it.1).collect();
        let items: Vec<Value> = self.google.into_iter().map(|it| it.1).collect();
        let lines: Vec<String> = self.syslog.into_iter().map(|it| it.1).collect();
        vec![
            Log {
                source_id: "cloudtrail",
                body: json!({ "Records": records }).to_string(),
            },
            Log {
                source_id: "google_workspace",
                body: json!({ "kind": "admin#reports#activities", "items": items }).to_string(),
            },
            Log {
                source_id: "syslog",
                body: lines.join("\n"),
            },
        ]
    }
}

pub(super) fn new_key<'a>(maker: &'a str, ip: &'a str, owner: &str, key: &str) -> Call<'a> {
    Call {
        who: Identity::User(maker),
        ip,
        service: "iam",
        name: "CreateAccessKey",
        request: json!({ "userName": owner }),
        response: json!({ "accessKey": { "accessKeyId": key, "status": "Active", "userName": owner } }),
    }
}

pub(super) fn role_taken<'a>(user: &'a str, ip: &'a str, key: &str, session: &str) -> Call<'a> {
    Call {
        who: Identity::User(user),
        ip,
        service: "sts",
        name: "AssumeRole",
        request: json!({
            "roleArn": "arn:aws:iam::123456789012:role/infra-admin", "roleSessionName": session,
        }),
        response: json!({ "credentials": { "accessKeyId": key } }),
    }
}

/// A step of a new password for the console.
pub(super) fn password_step<'a>(user: &'a str, ip: &'a str, name: &'a str) -> Call<'a> {
    Call {
        who: if user == "root" {
            Identity::Root
        } else {
            Identity::User(user)
        },
        ip,
        service: "signin",
        name,
        request: Value::Null,
        response: json!({ name: "Success" }),
    }
}

pub(super) fn trail_call<'a>(who: Identity<'a>, ip: &'a str, name: &'a str) -> Call<'a> {
    Call {
        who,
        ip,
        service: "cloudtrail",
        name,
        request: json!({ "name": "org-trail" }),
        response: Value::Null,
    }
}
