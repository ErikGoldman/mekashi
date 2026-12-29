//! What a service sees when a program misbehaves. The programs here are small scripts.

use std::path::Path;
use std::time::{Duration, Instant};

use decision_programs::ProgramClient;
use siem_contracts::decisions::{
    DecisionProgram, ProgramFailure, RawRetention, RetentionDecision, RetentionFacts,
};

fn client(script: &str, time_limit: Duration) -> ProgramClient<RawRetention> {
    let scripts = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/programs");
    ProgramClient::new(scripts.join(script), time_limit)
}

fn any_question() -> RetentionFacts {
    RetentionFacts {
        now: 0,
        written_at: 0,
        ttl_days: None,
        record_count: 0,
        records: vec![],
    }
}

#[tokio::test]
async fn a_program_that_misbehaves_gives_no_answer() {
    for (script, failure) in [
        ("does_not_exist.sh", ProgramFailure::Stopped),
        ("stops.sh", ProgramFailure::Stopped),
        ("answers_another_request.sh", ProgramFailure::BadReply),
        ("huge_reply.sh", ProgramFailure::BadReply),
    ] {
        let client = client(script, Duration::from_secs(20));
        let answer = client.ask(&any_question()).await;
        assert_eq!(answer, Err(failure), "{script}");
    }
}

#[tokio::test]
async fn a_program_that_is_silent_is_given_up() {
    let start = Instant::now();
    let client = client("silent.sh", Duration::from_millis(100));
    let answer = client.ask(&any_question()).await;
    assert_eq!(answer, Err(ProgramFailure::TimedOut));
    assert!(start.elapsed() < Duration::from_secs(10));
}

#[tokio::test]
async fn a_program_that_stopped_is_started_again() {
    let client = client("answers_once.sh", Duration::from_secs(20));
    for _ in 0..3 {
        let first = client.ask(&any_question()).await;
        assert_eq!(first, Ok(RetentionDecision::Delete));
        // The script has stopped, or its next reply never comes.
        assert_eq!(
            client.ask(&any_question()).await,
            Err(ProgramFailure::Stopped)
        );
    }
}
