//! What every program that runs a stage does before the first call.

use std::time::Duration;

use decision_programs::built_programs;
use siem_contracts::decisions::*;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::time::timeout;

#[tokio::test]
async fn a_damaged_start_is_refused_and_the_program_goes_on() {
    refuses_damaged_starts::<Alerting>().await;
    refuses_damaged_starts::<Batching>().await;
    refuses_damaged_starts::<Parsing>().await;
    refuses_damaged_starts::<Committing>().await;
    refuses_damaged_starts::<Detecting>().await;
    refuses_damaged_starts::<Scoring>().await;
}

async fn refuses_damaged_starts<S: StageLogic>() {
    let path = built_programs().join(S::PROGRAM).join(S::PROGRAM);
    let mut process = tokio::process::Command::new(path)
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .unwrap();
    let mut input = process.stdin.take().unwrap();
    let mut output = process.stdout.take().unwrap();
    let request = Request {
        protocol_version: PROTOCOL_VERSION,
        request_id: 7,
        question: BatchStart { attempts: vec![] },
    };
    let good = encode_message(&request).unwrap()[LENGTH_PREFIX_BYTES..].to_vec();
    let one_missing = [&good[..10], &1u32.to_le_bytes()].concat();
    let too_long = [&good[..], &[0]].concat();
    let other_version = [&[2], &good[1..]].concat();
    let done = [&7u64.to_le_bytes()[..], &[0, 0, 0, 0, 0]].concat();
    let refused = [&7u64.to_le_bytes()[..], &[1]].concat();
    for (message, expected) in [
        (&one_missing, &refused),
        (&too_long, &refused),
        (&other_version, &refused),
        (&good, &done),
    ] {
        let length = u32::try_from(message.len()).unwrap();
        input.write_all(&length.to_le_bytes()).await.unwrap();
        input.write_all(message).await.unwrap();
        let mut reply = vec![0; LENGTH_PREFIX_BYTES + expected.len()];
        // A program that makes a call first would wait for its reply forever.
        let read = output.read_exact(&mut reply);
        timeout(Duration::from_secs(20), read)
            .await
            .unwrap_or_else(|_| panic!("{} does not answer", S::PROGRAM))
            .unwrap();
        assert_eq!(&reply[LENGTH_PREFIX_BYTES..], expected);
    }
}
