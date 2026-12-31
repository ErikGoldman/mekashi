use serde_json::Value;
use siem_contracts::Timestamp;

/// All logs are from this day, so no code has to know the calendar.
pub const DAY: &str = "2026-01-15T";

pub struct TimeFormat {
    pub name: &'static str,
    /// Gets a time such as `2026-01-15T10:00:05.250Z`.
    pub write: fn(&str) -> Value,
    pub keeps_milliseconds: bool,
    /// VRL that makes a timestamp of the variable `time`.
    pub read: &'static str,
}

pub const AS_BEFORE: TimeFormat = TimeFormat {
    name: "the same times",
    write: |time| time.into(),
    keeps_milliseconds: true,
    read: r#"parse_timestamp!(time, "%+")"#,
};

pub const NEW_TIMES: [TimeFormat; 4] = [
    TimeFormat {
        name: "epoch seconds",
        write: |time| (unix_ms(time) / 1000).into(),
        keeps_milliseconds: false,
        read: "from_unix_timestamp!(to_int!(time))",
    },
    TimeFormat {
        name: "epoch milliseconds",
        write: |time| unix_ms(time).into(),
        keeps_milliseconds: true,
        read: r#"from_unix_timestamp!(to_int!(time), unit: "milliseconds")"#,
    },
    TimeFormat {
        name: "RFC 2822 times",
        write: |time| format!("Thu, 15 Jan 2026 {} +0000", clock(time)).into(),
        keeps_milliseconds: false,
        read: r#"parse_timestamp!(time, "%a, %d %b %Y %H:%M:%S %z")"#,
    },
    TimeFormat {
        name: "times of web servers",
        write: |time| format!("15/Jan/2026:{} +0000", clock(time)).into(),
        keeps_milliseconds: false,
        read: r#"parse_timestamp!(time, "%d/%b/%Y:%H:%M:%S %z")"#,
    },
];

fn unix_ms(time: &str) -> i64 {
    let time = Timestamp::try_from(time).expect("it is a time");
    time.unix_ms().expect("it is valid")
}

/// Such as `10:00:05`.
fn clock(time: &str) -> &str {
    let clock = time.strip_prefix(DAY).expect("all logs are from one day");
    &clock[..8]
}
