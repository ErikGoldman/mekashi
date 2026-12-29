//! What the runtime allows a program to do. AI will write some of these programs.

use std::time::{Duration, Instant};

use parsers::Parser;

use crate::stores::record;

pub const EVENT: &str = r#"{
    "event_time": t'2026-01-15T00:00:00.123456Z',
    "ocsf": {
        "category_uid": 0, "class_uid": 0, "activity_id": 0, "type_uid": 0, "severity_id": 1,
        "metadata": { "version": "1.3.0", "product": { "name": "p", "vendor_name": "v" } }
    },
    "unmapped": {}
}"#;

fn run(program: &str) -> Result<usize, String> {
    let parser = Parser::compile(program)?;
    parser
        .parse(&record("s", "r", b"body"))
        .map(|events| events.len())
}

#[test]
fn a_program_returns_a_list_of_events() {
    assert_eq!(run(&format!("[{EVENT}, {EVENT}]")), Ok(2));
}

#[test]
fn anything_else_is_an_error() {
    let wrong_type_uid = EVENT.replace(r#""type_uid": 0"#, r#""type_uid": 5"#);
    let extra_field = EVENT.replace(r#""unmapped": {}"#, r#""unmapped": {}, "extra": 1"#);
    let no_time = EVENT.replace("event_time", "time");
    let impossible_day = EVENT.replace(
        "t'2026-01-15T00:00:00.123456Z'",
        "\"2026-02-30T00:00:00.000Z\"",
    );
    let huge_class = EVENT.replace(r#""class_uid": 0"#, r#""class_uid": 9223372036854775807"#);
    for (program, reason) in [
        ("{}".to_owned(), "did not return a list"),
        ("[]".to_owned(), "returned no events"),
        ("[1]".to_owned(), "event_time"),
        (format!("[{EVENT}, 1]"), "event_time"),
        (format!("[{no_time}]"), "event_time"),
        (format!("[{impossible_day}]"), "event_time"),
        (format!("[{huge_class}]"), "type_uid"),
        (format!("[{extra_field}]"), "right form"),
        (format!("[{wrong_type_uid}]"), "type_uid"),
        ("parse_json!(.body)".to_owned(), "parse_json"),
        ("abort \"stop here\"".to_owned(), "stop here"),
    ] {
        let error = run(&program).unwrap_err();
        assert!(error.contains(reason), "{program}: {error}");
    }
}

#[test]
fn dangerous_functions_do_not_exist() {
    for call in [
        r#"get_env_var!("HOME")"#,
        "get_hostname!()",
        r#"dns_lookup!("example.com")"#,
        r#"reverse_dns!("192.0.2.1")"#,
        r#"http_request!("http://example.com")"#,
        "now()",
        "random_int!(0, 9)",
        "random_float!(0.0, 9.0)",
        "random_bool()",
        "random_bytes!(9)",
        "uuid_v4()",
        "uuid_v7()",
        r#"parse_grok!("a", "%{WORD}")"#,
        r#"decode_gzip!("a")"#,
        r#"decode_zlib!("a")"#,
        r#"decode_zstd!("a")"#,
        r#"decode_lz4!("a")"#,
        r#"decode_snappy!("a")"#,
        "range!(0, 9)",
        r#"log("a")"#,
    ] {
        let report = Parser::compile(&format!("[{call}]")).err();
        let report = report.unwrap_or_else(|| panic!("{call} is available"));
        assert!(report.contains("undefined function"), "{call}: {report}");
    }
}

#[test]
fn a_slow_program_is_stopped() {
    let nested = "for_each(numbers) -> |_i, _n| { count = count + 1 }";
    let program = format!(
        "numbers = split(\"{}\", \",\")\ncount = 0\nfor_each(numbers) -> |_i, _n| {{ {} }}\n[count]",
        "1,".repeat(3_000),
        nested.replace("count = count + 1", nested),
    );
    let parser = Parser::compile(&program)
        .unwrap()
        .with_time_limit(Duration::from_millis(100));
    let start = Instant::now();
    let error = parser.parse(&record("s", "r", b"")).unwrap_err();
    assert_eq!(error, "the program took too long");
    assert!(start.elapsed() < Duration::from_secs(5));
}
