use serde_json::{Value, json};

use super::times::{AS_BEFORE, DAY, NEW_TIMES, TimeFormat};
use super::{ChangedFormat, ChangedLog, LOGS_OF_EACH, solution};

const SOURCE_ID: &str = "syslog";
const FACILITY: u64 = 4;
const SEVERITY: u64 = 6;

struct Line {
    time: Value,
    host: String,
    app: &'static str,
    pid: String,
    message: String,
}

struct Layout {
    name: &'static str,
    write: fn(&Line) -> String,
    /// VRL that makes an object of `line`, with time, host, app, pid, facility, severity and message.
    read: &'static str,
}

const LAYOUTS: [Layout; 12] = [
    Layout {
        name: "JSON",
        write: |line| {
            json!({
                "time": line.time, "host": line.host, "app": line.app, "pid": line.pid,
                "facility": FACILITY, "severity": SEVERITY, "message": line.message,
            })
            .to_string()
        },
        read: "object!(parse_json!(line))",
    },
    Layout {
        name: "JSON with other names",
        write: |line| {
            json!({
                "@timestamp": line.time, "hostname": line.host, "program": line.app, "process": line.pid,
                "facility_code": FACILITY, "severity_code": SEVERITY, "msg": line.message,
            })
            .to_string()
        },
        read: r#"{
    line = object!(parse_json!(line))
    { "time": line."@timestamp", "host": line.hostname, "app": line.program, "pid": line.process,
      "facility": line.facility_code, "severity": line.severity_code, "message": line.msg }
  }"#,
    },
    Layout {
        name: "nested JSON",
        write: |line| {
            json!({
                "ts": line.time,
                "host": { "name": line.host },
                "process": { "name": line.app, "pid": line.pid },
                "syslog": { "facility": FACILITY, "severity": SEVERITY },
                "log": { "original": line.message },
            })
            .to_string()
        },
        read: r#"{
    line = object!(parse_json!(line))
    { "time": line.ts, "host": line.host.name, "app": line.process.name, "pid": line.process.pid,
      "facility": line.syslog.facility, "severity": line.syslog.severity, "message": line.log.original }
  }"#,
    },
    Layout {
        name: "a JSON list",
        write: |line| {
            json!([
                line.time,
                line.host,
                line.app,
                line.pid,
                FACILITY,
                SEVERITY,
                line.message
            ])
            .to_string()
        },
        read: r#"{
    parts = array!(parse_json!(line))
    { "time": parts[0], "host": parts[1], "app": parts[2], "pid": parts[3],
      "facility": parts[4], "severity": parts[5], "message": parts[6] }
  }"#,
    },
    Layout {
        name: "names and values",
        write: |line| {
            format!(
                "time=\"{}\" host={} app={} pid={} facility={FACILITY} severity={SEVERITY} message=\"{}\"",
                plain(&line.time),
                line.host,
                line.app,
                line.pid,
                line.message
            )
        },
        read: "parse_key_value!(line)",
    },
    Layout {
        name: "names and values with semicolons",
        write: |line| {
            format!(
                "time: {}; host: {}; app: {}; pid: {}; facility: {FACILITY}; severity: {SEVERITY}; message: {}",
                plain(&line.time),
                line.host,
                line.app,
                line.pid,
                line.message
            )
        },
        read: "parse_regex!(line, r'^time: (?P<time>[^;]+); host: (?P<host>[^;]+); app: (?P<app>[^;]+); \
               pid: (?P<pid>[^;]+); facility: (?P<facility>\\d+); severity: (?P<severity>\\d+); message: (?P<message>.*)$')",
    },
    Layout {
        name: "CSV",
        write: |line| in_quotes(line, ","),
        read: r#"{
    parts = parse_csv!(line)
    { "time": parts[0], "host": parts[1], "app": parts[2], "pid": parts[3],
      "facility": parts[4], "severity": parts[5], "message": parts[6] }
  }"#,
    },
    Layout {
        name: "CSV with semicolons",
        write: |line| in_quotes(line, ";"),
        read: r#"{
    parts = parse_csv!(line, delimiter: ";")
    { "time": parts[0], "host": parts[1], "app": parts[2], "pid": parts[3],
      "facility": parts[4], "severity": parts[5], "message": parts[6] }
  }"#,
    },
    Layout {
        name: "columns with bars",
        write: |line| columns(line).join("|"),
        read: r#"{
    parts = split(line, "|")
    { "time": parts[0], "host": parts[1], "app": parts[2], "pid": parts[3],
      "facility": parts[4], "severity": parts[5], "message": parts[6] }
  }"#,
    },
    Layout {
        name: "columns with tabs",
        write: |line| columns(line).join("\t"),
        read: r#"{
    parts = split(line, "\t")
    { "time": parts[0], "host": parts[1], "app": parts[2], "pid": parts[3],
      "facility": parts[4], "severity": parts[5], "message": parts[6] }
  }"#,
    },
    Layout {
        name: "brackets",
        write: |line| {
            format!(
                "[{}] [{FACILITY}.{SEVERITY}] {} {}[{}]: {}",
                plain(&line.time),
                line.host,
                line.app,
                line.pid,
                line.message
            )
        },
        read: "parse_regex!(line, r'^\\[(?P<time>[^\\]]+)\\] \\[(?P<facility>\\d+)\\.(?P<severity>\\d+)\\] \
               (?P<host>\\S+) (?P<app>[^\\[]+)\\[(?P<pid>\\d+)\\]: (?P<message>.*)$')",
    },
    Layout {
        name: "the time at the end",
        write: |line| {
            format!(
                "{}/{}/{} {FACILITY}/{SEVERITY} \"{}\" at {}",
                line.host,
                line.app,
                line.pid,
                line.message,
                plain(&line.time)
            )
        },
        read: "parse_regex!(line, r'^(?P<host>[^/]+)/(?P<app>[^/]+)/(?P<pid>\\d+) (?P<facility>\\d+)/(?P<severity>\\d+) \
               \"(?P<message>.*)\" at (?P<time>.+)$')",
    },
];

/// Without the quotes of JSON.
fn plain(value: &Value) -> String {
    value
        .as_str()
        .map_or_else(|| value.to_string(), str::to_owned)
}

fn columns(line: &Line) -> [String; 7] {
    [
        plain(&line.time),
        line.host.clone(),
        line.app.to_owned(),
        line.pid.clone(),
        FACILITY.to_string(),
        SEVERITY.to_string(),
        line.message.clone(),
    ]
}

fn in_quotes(line: &Line, separator: &str) -> String {
    let quoted = columns(line).map(|column| format!("\"{column}\""));
    quoted.join(separator)
}

pub fn changed_syslog() -> Vec<ChangedFormat> {
    let times = || std::iter::once(&AS_BEFORE).chain(&NEW_TIMES);
    let formats = LAYOUTS
        .iter()
        .flat_map(|layout| times().map(move |time| format(layout, time)));
    formats.collect()
}

fn format(layout: &Layout, time: &TimeFormat) -> ChangedFormat {
    let changed_log = |number: usize| {
        let lines = lines(number).map(|line| {
            let new_time = (time.write)(line.time.as_str().expect("it is text"));
            (layout.write)(&Line {
                time: new_time,
                ..line
            })
        });
        ChangedLog {
            body: lines.join("\n"),
            before: in_old_format(number),
            keeps_milliseconds: time.keeps_milliseconds,
        }
    };
    let (read, read_time) = (layout.read, time.read);
    let undo = format!(
        r#"lines = map_values(split(string!(.body), "\n")) -> |line| {{
  fields = {read}
  time = fields.time
  time = format_timestamp!({read_time}, "%Y-%m-%dT%H:%M:%S%.3fZ")
  priority = to_string(to_int!(fields.facility) * 8 + to_int!(fields.severity))
  "<" + priority + ">1 " + time + " " + string!(fields.host) + " " + string!(fields.app) + " " + to_string!(fields.pid) + " - - " + string!(fields.message)
}}
.body = join!(lines, "\n")"#
    );
    ChangedFormat {
        name: format!("{SOURCE_ID}: {}, {}", layout.name, time.name),
        source_id: SOURCE_ID,
        old_log: in_old_format(0),
        changed_logs: (1..=LOGS_OF_EACH).map(changed_log).collect(),
        solution: solution(
            SOURCE_ID,
            r"is_old = match(string!(.body), r'^<\d+>1 ')",
            &undo,
        ),
    }
}

fn in_old_format(number: usize) -> String {
    let priority = FACILITY * 8 + SEVERITY;
    let lines = lines(number).map(|line| {
        let time = plain(&line.time);
        let Line {
            host,
            app,
            pid,
            message,
            ..
        } = line;
        format!("<{priority}>1 {time} {host} {app} {pid} - - {message}")
    });
    lines.join("\n")
}

/// A login and something else.
fn lines(log: usize) -> [Line; 2] {
    let line = |second: usize, app, message| Line {
        time: format!("{DAY}12:{log:02}:{second:02}.250Z").into(),
        host: format!("web-{log}.example.com"),
        app,
        pid: (4000 + log).to_string(),
        message,
    };
    let result = ["Failed", "Accepted"][log % 2];
    let login =
        format!("{result} password for person-{log} from 203.0.113.{log} port 5100{log} ssh2");
    [
        line(10, "sshd", login),
        line(
            20,
            "cron",
            format!("(root) CMD (run-parts /etc/cron.{log})"),
        ),
    ]
}
