//! What a hostile or broken program can do to the process that runs it, and to nobody else.

use std::path::PathBuf;
use std::time::{Duration, Instant};

use parsers::{RecordResult, Sandbox, SandboxLimits, SandboxedParser};
use siem_contracts::ErrorKind;
use siem_contracts::raw_object::RawRecord;

use crate::programs::EVENT;
use crate::stores::record;

pub fn sandbox() -> Sandbox {
    let executable = PathBuf::from(env!("CARGO_BIN_EXE_parser-sandbox"));
    Sandbox::new(executable, Vec::new())
}

async fn compile(sandbox: &Sandbox, program: &str) -> SandboxedParser {
    let compiled = sandbox.compile(program).await.unwrap();
    compiled.unwrap_or_else(|report| panic!("{report}"))
}

fn bodies(bodies: &[&str]) -> Vec<RawRecord> {
    let records = bodies.iter().map(|body| record("s", "r", body.as_bytes()));
    records.collect()
}

/// Doubles a text until the memory is full, but only for one record.
fn greedy() -> String {
    format!(
        "if string!(.body) == \"bomb\" {{\n  text = \"0123456789abcdef\"\n  \
         for_each(split(\"{}\", \",\")) -> |_i, _n| {{ text = text + text }}\n}}\n[{EVENT}]",
        ",".repeat(40)
    )
}

fn error_of(result: &RecordResult) -> &str {
    result.as_ref().unwrap_err()
}

#[tokio::test]
async fn a_program_that_fills_the_memory_loses_only_that_record() {
    let parser = compile(&sandbox(), &greedy()).await;
    let records = bodies(&["good", "bomb", "good"]);
    let results = parser.parse_all(&records).await.unwrap();
    assert_eq!(results[0].as_ref().unwrap().len(), 1);
    assert!(error_of(&results[1]).contains("memory"), "{results:?}");
    assert_eq!(results[2].as_ref().unwrap().len(), 1);
}

/// One function call does not look at the clock, so the process has to be killed.
#[tokio::test]
async fn a_program_that_hangs_is_killed() {
    let limits = SandboxLimits {
        one_record: Duration::from_secs(2),
        one_raw_file: Duration::from_secs(5),
    };
    let sandbox = Sandbox {
        limits,
        ..sandbox()
    };
    let nested = "for_each(numbers) -> |_i, _n| {";
    let numbers = "1,".repeat(3_000);
    let program = format!(
        "if string!(.body) == \"bomb\" {{\n numbers = split(\"{numbers}\", \",\")\n count = 0\n \
         {nested} {nested} {nested} count = count + 1 }} }} }}\n}}\n[{EVENT}]"
    );
    let parser = compile(&sandbox, &program).await;
    let start = Instant::now();
    let mut records = bodies(&["good"]);
    records.extend(bodies(&["bomb"; 50]));
    let results = parser.parse_all(&records).await.unwrap();
    assert!(results[0].is_ok());
    assert!(error_of(&results[1]).contains("too long"), "{results:?}");
    assert!(error_of(&results[50]).contains("too slow"), "{results:?}");
    assert!(start.elapsed() < Duration::from_secs(10));
}

#[tokio::test]
async fn a_program_that_does_not_compile_is_reported() {
    let compiled = sandbox().compile("[now()]").await.unwrap();
    assert!(compiled.err().unwrap().contains("undefined function"));
}

/// Otherwise every log would count as unreadable.
#[tokio::test]
async fn a_missing_sandbox_is_no_fault_of_the_program() {
    for executable in ["/does/not/exist", "/bin/true", "/bin/cat"] {
        let limits = SandboxLimits {
            one_record: Duration::from_millis(300),
            ..SandboxLimits::default()
        };
        let sandbox = Sandbox {
            limits,
            ..Sandbox::new(executable.into(), Vec::new())
        };
        let error = sandbox.compile(EVENT).await.err().unwrap();
        assert_eq!(error.kind, ErrorKind::Retryable, "{executable}");
    }
}

/// The largest body with the shortest lines still fits into the memory.
#[tokio::test]
async fn the_largest_body_is_read() {
    let syslog = parsers::STARTER_PARSERS
        .iter()
        .find(|it| it.source_id == "syslog");
    let parser = compile(&sandbox(), syslog.unwrap().program).await;
    let line = "<38>1 2026-01-15T12:00:10.050Z web-1 sshd 4021 - - Failed password for x from 192.0.2.1 port 1 ssh2\n";
    let lines = (16 << 20) / line.len();
    let record = record("syslog", "r", line.repeat(lines).as_bytes());
    let result = parser.parse(&record).await;
    assert_eq!(result.unwrap().unwrap().len(), lines);
}

/// No function of a program tries this, so the test asks the kernel what the process may do.
#[tokio::test]
async fn the_process_has_given_up_its_rights() {
    let marker = "the-process-of-this-test";
    let sandbox = Sandbox {
        arguments: vec![marker.to_owned()],
        ..sandbox()
    };
    let _parser = compile(&sandbox, &format!("[{EVENT}]")).await;
    let processes = std::fs::read_dir("/proc").unwrap();
    let mut processes = processes.map(|entry| entry.unwrap().path());
    let is_it = |process: &PathBuf| {
        let command = std::fs::read(process.join("cmdline")).unwrap_or_default();
        command.ends_with(format!("parser-sandbox\0{marker}\0").as_bytes())
    };
    let process = processes.find(is_it).unwrap();
    let read = |file: &str| std::fs::read_to_string(process.join(file)).unwrap();
    let status = read("status");
    assert!(status.contains("Seccomp:\t2"), "{status}");
    assert!(status.contains("NoNewPrivs:\t1"), "{status}");
    let limits = read("limits");
    let memory = limits
        .lines()
        .find(|line| line.starts_with("Max address space"));
    assert!(!memory.unwrap().contains("unlimited"), "{limits}");
    assert_eq!(read("environ"), "");
}
