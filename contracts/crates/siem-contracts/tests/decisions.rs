//! Known answers for the verified core. To rewrite `suite/decisions.json` after a deliberate
//! change, run the tests with `UPDATE_FIXTURES=1`.

mod fixture_files;

use serde::Serialize;
use siem_contracts::decisions::*;
use siem_contracts::raw_object::RawRecord;

use fixture_files::{contracts, matches_file};

#[derive(Serialize)]
struct KnownAnswer {
    program: &'static str,
    name: &'static str,
    question: String,
    answer: String,
    /// Hex of the whole message after its length prefix.
    request: String,
    reply: String,
}

const REQUEST_ID: u64 = 7;

fn known<D: Decision>(name: &'static str, question: D::Question, answer: D::Answer) -> KnownAnswer {
    let request = Request {
        protocol_version: PROTOCOL_VERSION,
        request_id: REQUEST_ID,
        question: question.clone(),
    };
    let reply = Reply {
        request_id: REQUEST_ID,
        body: ReplyBody::Answer(answer.clone()),
    };
    KnownAnswer {
        program: D::PROGRAM,
        name,
        question: format!("{question:?}"),
        answer: format!("{answer:?}"),
        request: round_trip_hex(&request),
        reply: round_trip_hex(&reply),
    }
}

fn round_trip_hex<T>(message: &T) -> String
where
    T: borsh::BorshSerialize + borsh::BorshDeserialize + PartialEq + std::fmt::Debug,
{
    let bytes = encode_message(message).unwrap();
    let (prefix, content) = bytes.split_at(LENGTH_PREFIX_BYTES);
    assert_eq!(prefix, (content.len() as u32).to_le_bytes());
    assert_eq!(&decode_message::<T>(content).unwrap(), message);
    content.iter().map(|byte| format!("{byte:02x}")).collect()
}

const DAY_MS: u64 = 86_400_000;
fn spend_counter() -> Vec<KnownAnswer> {
    const TODAY: u32 = 20_260_115;
    let totals =
        |day, (spent_today, alerted_today), (spent_this_month, alerted_this_month)| SpendTotals {
            day,
            spent_today,
            spent_this_month,
            alerted_today,
            alerted_this_month,
        };
    let rules = AlertRules {
        daily_limit: Some(100),
        monthly_limit: Some(1000),
        percents: vec![50, 80, 100],
        every_percent_after: 50,
    };
    let case = |name, rules: &AlertRules, before, (day, cost), after, (daily, monthly)| {
        known::<SpendCounter>(
            name,
            SpendFacts {
                totals: before,
                rules: rules.clone(),
                day,
                cost,
            },
            SpendResult {
                totals: after,
                daily_alert: daily,
                monthly_alert: monthly,
            },
        )
    };
    let no_limits = AlertRules {
        daily_limit: None,
        monthly_limit: Some(0),
        ..rules.clone()
    };
    let steps_only = AlertRules {
        percents: vec![],
        ..rules.clone()
    };
    let listed_only = AlertRules {
        every_percent_after: 0,
        ..rules.clone()
    };
    vec![
        case(
            "below every threshold",
            &rules,
            totals(TODAY, (10, 0), (10, 0)),
            (TODAY, 39),
            totals(TODAY, (49, 0), (49, 0)),
            (None, None),
        ),
        case(
            "exactly at a threshold",
            &rules,
            totals(TODAY, (10, 0), (10, 0)),
            (TODAY, 40),
            totals(TODAY, (50, 50), (50, 0)),
            (Some(50), None),
        ),
        case(
            "a threshold alerts once",
            &rules,
            totals(TODAY, (50, 50), (50, 0)),
            (TODAY, 20),
            totals(TODAY, (70, 50), (70, 0)),
            (None, None),
        ),
        case(
            "one alert for several thresholds",
            &rules,
            totals(TODAY, (10, 0), (10, 0)),
            (TODAY, 75),
            totals(TODAY, (85, 80), (85, 0)),
            (Some(80), None),
        ),
        case(
            "steps after the last listed threshold",
            &rules,
            totals(TODAY, (149, 100), (149, 0)),
            (TODAY, 61),
            totals(TODAY, (210, 200), (210, 0)),
            (Some(200), None),
        ),
        case(
            "the day and the month alert together",
            &rules,
            totals(TODAY, (0, 0), (450, 0)),
            (TODAY, 100),
            totals(TODAY, (100, 100), (550, 50)),
            (Some(100), Some(50)),
        ),
        case(
            "a new day starts again and the month goes on",
            &rules,
            totals(TODAY, (90, 80), (510, 50)),
            (TODAY + 1, 60),
            totals(TODAY + 1, (60, 50), (570, 50)),
            (Some(50), None),
        ),
        case(
            "a new month starts both again",
            &rules,
            totals(20_260_131, (90, 80), (990, 80)),
            (20_260_201, 5),
            totals(20_260_201, (5, 0), (5, 0)),
            (None, None),
        ),
        case(
            "a late cost counts today",
            &rules,
            totals(20_260_201, (5, 0), (5, 0)),
            (20_260_131, 5),
            totals(20_260_201, (10, 0), (10, 0)),
            (None, None),
        ),
        case(
            "no limits",
            &no_limits,
            totals(TODAY, (0, 0), (0, 0)),
            (TODAY, 5000),
            totals(TODAY, (5000, 0), (5000, 0)),
            (None, None),
        ),
        case(
            "steps without a listed threshold",
            &steps_only,
            totals(TODAY, (0, 0), (0, 0)),
            (TODAY, 120),
            totals(TODAY, (120, 100), (120, 0)),
            (Some(100), None),
        ),
        case(
            "no steps after the listed thresholds",
            &listed_only,
            totals(TODAY, (100, 100), (100, 0)),
            (TODAY, 200),
            totals(TODAY, (300, 100), (300, 0)),
            (None, None),
        ),
        case(
            "the largest total does not overflow",
            &no_limits,
            totals(TODAY, (u64::MAX, 0), (u64::MAX - 1, 0)),
            (TODAY, 5),
            totals(TODAY, (u64::MAX, 0), (u64::MAX, 0)),
            (None, None),
        ),
    ]
}

fn raw_retention() -> Vec<KnownAnswer> {
    use RecordState::{Discarded, Parsed, Pending};
    let written_at = 1_000;
    let expiry = written_at + 30 * DAY_MS;
    let case = |name, now, ttl_days, record_count, records: &[RecordState], decision| {
        let facts = RetentionFacts {
            now,
            written_at,
            ttl_days,
            record_count,
            records: records.to_vec(),
        };
        known::<RawRetention>(name, facts, decision)
    };
    let done = [Parsed, Discarded];
    use RetentionDecision::{Delete, Keep};
    vec![
        case("expired and complete", expiry, Some(30), 2, &done, Delete),
        case(
            "one millisecond too early",
            expiry - 1,
            Some(30),
            2,
            &done,
            Keep,
        ),
        case("kept forever", u64::MAX, None, 2, &done, Keep),
        case(
            "one record is pending",
            expiry,
            Some(30),
            2,
            &[Parsed, Pending],
            Keep,
        ),
        case(
            "a record is missing from the list",
            expiry,
            Some(30),
            3,
            &done,
            Keep,
        ),
        case(
            "the list is longer than the object",
            expiry,
            Some(30),
            1,
            &done,
            Keep,
        ),
        case("no records", expiry, Some(30), 0, &[], Delete),
        case("the clock is behind", 0, Some(0), 2, &done, Keep),
        case(
            "the largest TTL does not overflow",
            u64::MAX,
            Some(u32::MAX),
            2,
            &done,
            Delete,
        ),
    ]
}

fn record_framing() -> Vec<KnownAnswer> {
    let records = vec![
        RawRecord {
            header: b"{}".to_vec(),
            body: vec![0, 255],
        },
        RawRecord {
            header: b"h".to_vec(),
            body: vec![],
        },
    ];
    let framed = b"SIEMRAW1\x02\0\0\0\x02\0\0\0{}\x02\0\0\0\0\xff\x01\0\0\0h\0\0\0\0".to_vec();
    let empty = b"SIEMRAW1\0\0\0\0".to_vec();
    let damaged = |name, bytes: Vec<u8>| {
        known::<RecordFraming>(name, FramingQuestion::Decode(bytes), FramingAnswer::Damaged)
    };
    let with = |index: usize, byte: u8| {
        let mut bytes = framed.clone();
        bytes[index] = byte;
        bytes
    };
    vec![
        known::<RecordFraming>(
            "encode",
            FramingQuestion::Encode(records.clone()),
            FramingAnswer::Encoded(framed.clone()),
        ),
        known::<RecordFraming>(
            "decode",
            FramingQuestion::Decode(framed.clone()),
            FramingAnswer::Decoded(records),
        ),
        known::<RecordFraming>(
            "encode nothing",
            FramingQuestion::Encode(vec![]),
            FramingAnswer::Encoded(empty.clone()),
        ),
        known::<RecordFraming>(
            "decode nothing",
            FramingQuestion::Decode(empty),
            FramingAnswer::Decoded(vec![]),
        ),
        damaged("an empty object", vec![]),
        damaged(
            "the last byte is missing",
            framed[..framed.len() - 1].into(),
        ),
        damaged("a byte is left over", [&framed[..], b"\0"].concat()),
        damaged("another format version", with(7, b'2')),
        damaged("a record count that is too high", with(8, 3)),
        damaged("a record count that is too low", with(8, 1)),
        damaged("a length far past the end", with(15, 0xff)),
    ]
}

fn commit_planner() -> Vec<KnownAnswer> {
    let version = |parser_id: &str, promotion_seq| ParserVersion {
        parser_id: parser_id.into(),
        promotion_seq,
    };
    let case = |name, active, incoming, plan| {
        known::<CommitPlanner>(name, CommitFacts { active, incoming }, plan)
    };
    vec![
        case("first batch", None, version("a", 1), CommitPlan::Append),
        case(
            "newer parser",
            Some(version("a", 1)),
            version("b", 2),
            CommitPlan::Replace,
        ),
        case(
            "older parser arrives late",
            Some(version("b", 2)),
            version("a", 1),
            CommitPlan::Skip,
        ),
        case(
            "the same batch again",
            Some(version("a", 1)),
            version("a", 1),
            CommitPlan::Skip,
        ),
        case(
            "a rollback has a higher number",
            Some(version("b", 2)),
            version("a", 3),
            CommitPlan::Replace,
        ),
        case(
            "two parsers with one number",
            Some(version("a", 1)),
            version("b", 1),
            CommitPlan::Inconsistent,
        ),
    ]
}

fn parser_promotion() -> Vec<KnownAnswer> {
    let case = |name, last_promotion_seq, required: &[&str], results: &[(&str, bool)], decision| {
        let facts = PromotionFacts {
            last_promotion_seq,
            required_checks: required.iter().map(|check| check.to_string()).collect(),
            results: results
                .iter()
                .map(|(check, passed)| CheckResult {
                    check: check.to_string(),
                    passed: *passed,
                })
                .collect(),
        };
        known::<ParserPromotion>(name, facts, decision)
    };
    let required = ["old_tests", "new_tests"];
    let promote = |promotion_seq| PromotionDecision::Promote { promotion_seq };
    use PromotionDecision::Refuse;
    vec![
        case(
            "every check passed",
            4,
            &required,
            &[("new_tests", true), ("old_tests", true)],
            promote(5),
        ),
        case(
            "a check failed",
            4,
            &required,
            &[("old_tests", true), ("new_tests", false)],
            Refuse,
        ),
        case(
            "a check is missing",
            4,
            &required,
            &[("old_tests", true)],
            Refuse,
        ),
        case(
            "a check both passed and failed",
            4,
            &["old_tests"],
            &[("old_tests", true), ("old_tests", false)],
            Refuse,
        ),
        case(
            "a failed check that is not required",
            4,
            &["old_tests"],
            &[("old_tests", true), ("extra", false)],
            promote(5),
        ),
        case("nothing is required", 4, &[], &[], Refuse),
        case(
            "no number is left",
            u64::MAX,
            &["old_tests"],
            &[("old_tests", true)],
            Refuse,
        ),
    ]
}

fn escalation() -> Vec<KnownAnswer> {
    let case = |name, math_score, review, next| {
        let facts = EscalationFacts {
            math_score,
            investigate_at: 70,
            review,
        };
        known::<Escalation>(name, facts, next)
    };
    use ModelReview::{Escalate, Failed, NotRun};
    use NextStep::{Dismiss, Investigate, LeaveUnreviewed};
    vec![
        case("the model escalates a low score", 0, Escalate, Investigate),
        case(
            "the model dismisses a high score",
            100,
            ModelReview::Dismiss,
            Dismiss,
        ),
        case("a high score without a review", 70, NotRun, Investigate),
        case("a low score without a review", 69, NotRun, LeaveUnreviewed),
        case("a high score with a failed review", 70, Failed, Investigate),
        case(
            "a low score with a failed review",
            69,
            Failed,
            LeaveUnreviewed,
        ),
    ]
}

fn batch_disposition() -> Vec<KnownAnswer> {
    let save = |item: &str, receipt: &str| SavedItem {
        item: item.into(),
        receipt: receipt.into(),
    };
    let case = |name,
                saved: &[SavedItem],
                messages: &[(u32, &str, Progress)],
                destinations: &[Destination]| {
        let facts = BatchFacts {
            max_attempts: 5,
            saved: saved.to_vec(),
            messages: messages
                .iter()
                .map(|&(attempt, item, progress)| MessageFacts {
                    attempt,
                    item: item.into(),
                    progress,
                })
                .collect(),
        };
        let plan = BatchPlan {
            destinations: destinations.to_vec(),
        };
        known::<BatchDisposition>(name, facts, plan)
    };
    use Destination::{DeadLetter, Retry, Succeeded};
    use Progress::{NotTried, Tried, Unusable};
    vec![
        case("an empty batch", &[], &[], &[]),
        case(
            "one of each",
            &[save("a", "v1")],
            &[
                (1, "a", Tried),
                (1, "b", Tried),
                (1, "", Unusable),
                (1, "", NotTried),
            ],
            &[Succeeded, Retry, DeadLetter, Retry],
        ),
        case(
            "a receipt for another record saves nothing",
            &[save("b", "v1"), save("ab", "v1"), save("", "v1")],
            &[(1, "a", Tried), (5, "a", Tried), (1, "", Tried)],
            &[Retry, DeadLetter, Retry],
        ),
        case(
            "a write without a receipt",
            &[save("a", "")],
            &[(1, "a", Tried)],
            &[Retry],
        ),
        case(
            "one write covers a record that was delivered twice",
            &[save("a", ""), save("a", "v1")],
            &[(1, "a", Tried), (2, "a", Tried)],
            &[Succeeded, Succeeded],
        ),
        case(
            "the last attempt",
            &[],
            &[(4, "a", Tried), (5, "b", Tried), (6, "", Tried)],
            &[Retry, DeadLetter, DeadLetter],
        ),
        case(
            "a message that was never tried is not given up",
            &[],
            &[(9, "", NotTried)],
            &[Retry],
        ),
        case(
            "a late success still succeeds",
            &[save("a", "v1")],
            &[(9, "a", Tried)],
            &[Succeeded],
        ),
    ]
}

fn inbox_cleanup() -> Vec<KnownAnswer> {
    use InboxDecision::{Delete, Keep};
    let case = |name, now, finished_path: &str, decision| {
        let facts = InboxFacts {
            now,
            written_day: 20_000,
            keep_days: 35,
            path: "inbox/a".into(),
            finished_path: finished_path.into(),
        };
        known::<InboxCleanup>(name, facts, decision)
    };
    let first_moment = 20_036 * DAY_MS;
    vec![
        case("old and finished", first_moment, "inbox/a", Delete),
        case(
            "one millisecond too early",
            first_moment - 1,
            "inbox/a",
            Keep,
        ),
        case("another copy is finished", first_moment, "inbox/b", Keep),
        case("no copy is finished", first_moment, "", Keep),
        case("the clock is behind", 0, "inbox/a", Keep),
        known::<InboxCleanup>(
            "the largest numbers do not overflow",
            InboxFacts {
                now: u64::MAX,
                written_day: u64::MAX,
                keep_days: u32::MAX,
                path: vec![],
                finished_path: vec![],
            },
            Keep,
        ),
    ]
}

fn batch_split() -> Vec<KnownAnswer> {
    let case = |name, record_bytes: &[u64], group_lengths: &[u32]| {
        let facts = SplitFacts {
            max_bytes: 100,
            group_overhead: 10,
            record_bytes: record_bytes.to_vec(),
        };
        let plan = SplitPlan {
            group_lengths: group_lengths.to_vec(),
        };
        known::<BatchSplit>(name, facts, plan)
    };
    vec![
        case("no records", &[], &[]),
        case("all fit exactly", &[30, 30, 30], &[3]),
        case("one byte too many", &[30, 30, 31], &[2, 1]),
        case("a record that is too large", &[30, 500, 30, 30], &[1, 1, 2]),
        case("a too large record comes first", &[91, 0], &[1, 1]),
        case("sizes that would overflow", &[u64::MAX, u64::MAX], &[1, 1]),
    ]
}

fn parse_accounting() -> Vec<KnownAnswer> {
    use Accounting::{Complete, Incomplete};
    let case = |name, event_count, parsed: &[(u64, u32)], failed: &[u64], accounting| {
        let output = ParseOutput {
            record_count: 3,
            event_count,
            parsed: parsed
                .iter()
                .map(|&(record_index, events)| ParsedRecord {
                    record_index,
                    events,
                })
                .collect(),
            failed: failed.to_vec(),
        };
        known::<ParseAccounting>(name, output, accounting)
    };
    let nothing = ParseOutput {
        record_count: 0,
        event_count: 0,
        parsed: vec![],
        failed: vec![],
    };
    vec![
        case(
            "every record is parsed",
            4,
            &[(0, 1), (1, 2), (2, 1)],
            &[],
            Complete,
        ),
        case("one record failed", 2, &[(0, 1), (2, 1)], &[1], Complete),
        case("every record failed", 0, &[], &[0, 1, 2], Complete),
        case("a record is missing", 2, &[(0, 1), (2, 1)], &[], Incomplete),
        case("the last record is missing", 1, &[(0, 1)], &[1], Incomplete),
        case(
            "a record is parsed and failed",
            3,
            &[(0, 1), (1, 1), (2, 1)],
            &[1],
            Incomplete,
        ),
        case(
            "a failure is there twice",
            1,
            &[(0, 1)],
            &[1, 1, 2],
            Incomplete,
        ),
        case(
            "a record that does not exist",
            1,
            &[(3, 1)],
            &[0, 1, 2],
            Incomplete,
        ),
        case(
            "a parsed record without events",
            2,
            &[(0, 1), (1, 0), (2, 1)],
            &[],
            Incomplete,
        ),
        case(
            "an event is lost",
            3,
            &[(0, 1), (1, 2), (2, 1)],
            &[],
            Incomplete,
        ),
        case("the wrong order", 0, &[], &[1, 0, 2], Incomplete),
        known::<ParseAccounting>("no records", nothing, Complete),
    ]
}

fn commit_trace() -> Vec<KnownAnswer> {
    use StepKind::{Announced, CommitTried, Finished, OthersCommitted, Sent};
    use TraceVerdict::{Breaks, Follows};
    let case = |name, steps: &[(StepKind, u64, u64)], verdict| {
        let steps = steps
            .iter()
            .map(|&(kind, snapshot, promotion_seq)| TraceStep {
                kind,
                snapshot,
                version: ParserVersion {
                    parser_id: format!("parser-{promotion_seq}"),
                    promotion_seq,
                },
            });
        let facts = TraceFacts {
            steps: steps.collect(),
        };
        known::<CommitTrace>(name, facts, verdict)
    };
    let stored = [(Sent, 0, 1), (CommitTried, 0, 1)];
    let after_storing = |steps: &[(StepKind, u64, u64)]| [&stored, steps].concat();
    vec![
        case("nothing happened", &[], Follows),
        case(
            "stored, announced and finished",
            &after_storing(&[(Announced, 1, 1), (Finished, 1, 1)]),
            Follows,
        ),
        case(
            "a crash after the commit, and a second delivery",
            &after_storing(&[(Sent, 0, 1), (Announced, 1, 1), (Finished, 1, 1)]),
            Follows,
        ),
        case(
            "two workers, of which one is late",
            &[
                (Sent, 0, 1),
                (Sent, 0, 2),
                (CommitTried, 0, 2),
                (CommitTried, 0, 1),
                (Finished, 1, 1),
                (Announced, 1, 2),
                (Finished, 1, 2),
            ],
            Follows,
        ),
        case(
            "a commit for others comes in between",
            &[
                (Sent, 0, 1),
                (OthersCommitted, 0, 0),
                (CommitTried, 0, 1),
                (CommitTried, 1, 1),
                (Announced, 2, 1),
                (Finished, 2, 1),
            ],
            Follows,
        ),
        case(
            "finished without a commit",
            &[(Sent, 0, 1), (Finished, 0, 1)],
            Breaks,
        ),
        case(
            "finished after a commit that was refused",
            &[
                (Sent, 0, 1),
                (OthersCommitted, 0, 0),
                (CommitTried, 0, 1),
                (Finished, 1, 1),
            ],
            Breaks,
        ),
        case(
            "finished before it was announced",
            &after_storing(&[(Finished, 1, 1), (Announced, 1, 1)]),
            Breaks,
        ),
        case(
            "announced before it was stored",
            &[(Sent, 0, 1), (Announced, 0, 1)],
            Breaks,
        ),
        case(
            "stored twice",
            &after_storing(&[(CommitTried, 1, 1)]),
            Breaks,
        ),
        case(
            "an older parser replaces a newer one",
            &[
                (Sent, 0, 1),
                (Sent, 0, 2),
                (CommitTried, 0, 2),
                (CommitTried, 1, 1),
            ],
            Breaks,
        ),
        case("stored without a message", &[(CommitTried, 0, 1)], Breaks),
        case(
            "a snapshot that does not exist",
            &[(Sent, 0, 1), (CommitTried, 1, 1)],
            Breaks,
        ),
    ]
}

fn ingest_trace() -> Vec<KnownAnswer> {
    use IngestStepKind::*;
    use TraceVerdict::{Breaks, Follows};
    let case = |name, steps: &[(IngestStepKind, u64)], verdict| {
        let steps = steps
            .iter()
            .map(|&(kind, place)| IngestStep { kind, place });
        let facts = IngestTraceFacts {
            steps: steps.collect(),
        };
        known::<IngestTrace>(name, facts, verdict)
    };
    let in_file = |file| {
        [
            (FileSaved, file),
            (StatusCreated, file),
            (FileAnnounced, file),
        ]
    };
    let large = [(BodySaved, 0), (SentWithBody, 0), (Acknowledged, 0)];
    vec![
        case("nothing happened", &[], Follows),
        case(
            "a small log",
            &[
                &[(SentWhole, 0), (Acknowledged, 0)][..],
                &in_file(0),
                &[(Finished, 0)],
            ]
            .concat(),
            Follows,
        ),
        case(
            "a large log",
            &[
                &large[..],
                &in_file(0),
                &[(BodyMarked, 0), (Finished, 0), (BodyDeleted, 0)],
            ]
            .concat(),
            Follows,
        ),
        case(
            "a crash after the raw file, and a retry with other logs",
            &[
                &[(SentWhole, 0), (Acknowledged, 0), (FileSaved, 0)][..],
                &in_file(1),
                &[(Finished, 0)],
            ]
            .concat(),
            Follows,
        ),
        case(
            "a repeated request while the first is stored",
            &[
                &[(SentWhole, 0)][..],
                &in_file(0),
                &[(SentWhole, 0), (Acknowledged, 0), (Finished, 0)],
                &[(Finished, 0)],
            ]
            .concat(),
            Follows,
        ),
        case(
            "acknowledged before it was sent",
            &[(Acknowledged, 0), (SentWhole, 0)],
            Breaks,
        ),
        case(
            "a message about a body that is not there",
            &[(BodySaved, 0), (SentWithBody, 1)],
            Breaks,
        ),
        case(
            "a raw file with a log that nobody sent",
            &[(FileSaved, 0)],
            Breaks,
        ),
        case(
            "a status without a raw file",
            &[(SentWhole, 0), (StatusCreated, 0)],
            Breaks,
        ),
        case(
            "announced without a status",
            &[(SentWhole, 0), (FileSaved, 0), (FileAnnounced, 0)],
            Breaks,
        ),
        case(
            "finished before the raw file was announced",
            &[
                (SentWhole, 0),
                (FileSaved, 0),
                (StatusCreated, 0),
                (Finished, 0),
            ],
            Breaks,
        ),
        case(
            "marked before the raw file was announced",
            &[&large[..], &[(FileSaved, 0), (BodyMarked, 0)]].concat(),
            Breaks,
        ),
        case(
            "another body is deleted than the marked one",
            &[
                &large[..],
                &in_file(0),
                &[(BodyMarked, 0), (BodyDeleted, 1)],
            ]
            .concat(),
            Breaks,
        ),
        case(
            "a message about a deleted body",
            &[
                &large[..],
                &in_file(0),
                &[(BodyMarked, 0), (BodyDeleted, 0), (SentWithBody, 0)],
            ]
            .concat(),
            Breaks,
        ),
    ]
}

#[test]
fn known_answers_match_the_shared_file() {
    let answers: Vec<KnownAnswer> = [
        spend_counter(),
        raw_retention(),
        record_framing(),
        commit_planner(),
        parser_promotion(),
        escalation(),
        batch_disposition(),
        inbox_cleanup(),
        batch_split(),
        parse_accounting(),
        commit_trace(),
        ingest_trace(),
    ]
    .into_iter()
    .flatten()
    .collect();
    let mut json = serde_json::to_string_pretty(&answers).unwrap();
    json.push('\n');
    matches_file(&contracts().join("suite/decisions.json"), json.as_bytes());
}

#[test]
fn the_bytes_of_a_request_are_as_documented() {
    let request = Request {
        protocol_version: 1,
        request_id: 258,
        question: CommitFacts {
            active: None,
            incoming: ParserVersion {
                parser_id: "p".into(),
                promotion_seq: 3,
            },
        },
    };
    let expected = [
        &[24, 0, 0, 0][..],        // length of what follows
        &[1, 0],                   // protocol_version
        &[2, 1, 0, 0, 0, 0, 0, 0], // request_id
        &[0],                      // active is absent
        &[1, 0, 0, 0, b'p'],       // incoming.parser_id
        &[3, 0, 0, 0, 0, 0, 0, 0], // incoming.promotion_seq
    ]
    .concat();
    assert_eq!(encode_message(&request).unwrap(), expected);
}

#[test]
fn damaged_messages_are_refused() {
    let reply = Reply {
        request_id: 1,
        body: ReplyBody::Answer(CommitPlan::Skip),
    };
    let bytes = encode_message(&reply).unwrap()[LENGTH_PREFIX_BYTES..].to_vec();
    let decode = |bytes: &[u8]| decode_message::<Reply<CommitPlan>>(bytes);

    assert_eq!(decode(&bytes), Ok(reply));
    for length in 0..bytes.len() {
        assert_eq!(decode(&bytes[..length]), Err(WireError::Damaged));
    }
    assert_eq!(
        decode(&[&bytes[..], &[0]].concat()),
        Err(WireError::Damaged)
    );
    let mut unknown_variant = bytes;
    *unknown_variant.last_mut().unwrap() = 4;
    assert_eq!(decode(&unknown_variant), Err(WireError::Damaged));
}

#[tokio::test]
async fn the_stand_ins_give_the_known_answers() {
    use siem_contracts::testing::*;
    check_stand_in(&UnverifiedRetention, raw_retention()).await;
    check_stand_in(&UnverifiedFraming, record_framing()).await;
    check_stand_in(&UnverifiedCommitPlanner, commit_planner()).await;
    check_stand_in(&UnverifiedDisposition, batch_disposition()).await;
    check_stand_in(&UnverifiedInboxCleanup, inbox_cleanup()).await;
    check_stand_in(&UnverifiedSplit, batch_split()).await;
    check_stand_in(&UnverifiedAccounting, parse_accounting()).await;
    check_stand_in(&UnverifiedCommitTrace, commit_trace()).await;
    check_stand_in(&UnverifiedIngestTrace, ingest_trace()).await;
}

async fn check_stand_in<D: Decision>(program: &impl DecisionProgram<D>, known: Vec<KnownAnswer>) {
    for KnownAnswer {
        name,
        request,
        reply,
        ..
    } in known
    {
        let request: Request<D::Question> = decode_message(&from_hex(&request)).unwrap();
        let reply: Reply<D::Answer> = decode_message(&from_hex(&reply)).unwrap();
        let answer = program.ask(&request.question).await.unwrap();
        assert_eq!(ReplyBody::Answer(answer), reply.body, "{name}");
    }
}

fn from_hex(hex: &str) -> Vec<u8> {
    hex.as_bytes()
        .chunks(2)
        .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
        .collect()
}
