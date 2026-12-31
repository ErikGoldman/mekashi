//! Known answers for the verified core. To rewrite `suite/decisions.json` after a deliberate
//! change, run the tests with `UPDATE_FIXTURES=1`.

mod fixture_files;

use serde::Serialize;
use siem_contracts::decisions::*;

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

fn record_marking() -> Vec<KnownAnswer> {
    use RecordState::{Discarded, Parsed, Pending};
    let case = |name, marked: (u64, &[RecordState]), batch: (u64, &[bool]), decision| {
        let facts = MarkFacts {
            deletion_started: false,
            marked_seq: marked.0,
            states: marked.1.to_vec(),
            batch_seq: batch.0,
            parsed: batch.1.to_vec(),
        };
        known::<RecordMarking>(name, facts, decision)
    };
    let write = |states: &[RecordState]| MarkDecision::Write {
        states: states.to_vec(),
    };
    let gone = MarkFacts {
        deletion_started: true,
        marked_seq: 1,
        states: vec![Parsed],
        batch_seq: 2,
        parsed: vec![false],
    };
    vec![
        case(
            "the first result",
            (0, &[Pending, Pending]),
            (1, &[true, false]),
            write(&[Parsed, Pending]),
        ),
        case(
            "a newer parser is on its way",
            (1, &[Parsed, Pending]),
            (2, &[false, false]),
            write(&[Pending, Pending]),
        ),
        case(
            "the same parser again",
            (2, &[Pending, Pending]),
            (2, &[true, true]),
            write(&[Parsed, Parsed]),
        ),
        case(
            "an older parser",
            (2, &[Pending]),
            (1, &[true]),
            MarkDecision::Older,
        ),
        case(
            "a discarded record",
            (1, &[Discarded, Pending]),
            (2, &[true, true]),
            write(&[Discarded, Parsed]),
        ),
        case(
            "other records",
            (0, &[Pending]),
            (1, &[true, true]),
            MarkDecision::Mismatch,
        ),
        case("no records", (0, &[]), (1, &[]), write(&[])),
        known::<RecordMarking>("the deletion started", gone, MarkDecision::Gone),
    ]
}

fn case_status() -> Vec<KnownAnswer> {
    let named = |name, changes, new_signals, decision| {
        let event = CaseEvent::Named { new_signals };
        known::<CaseStatusRule>(name, CaseFacts { changes, event }, decision)
    };
    let judged = |name, changes, changes_seen, decision| {
        let event = CaseEvent::Judged { changes_seen };
        known::<CaseStatusRule>(name, CaseFacts { changes, event }, decision)
    };
    use CaseDecision::{Close, Keep, Open};
    vec![
        named("the first signal", 0, 1, Open { changes: 1 }),
        named("many signals at once", 4, 200, Open { changes: 5 }),
        named("only known signals", 4, 0, Keep),
        named(
            "the largest number",
            u64::MAX,
            1,
            Open { changes: u64::MAX },
        ),
        judged("the person saw everything", 4, 4, Close),
        judged("the case has changed since", 5, 4, Keep),
        judged("a number that never was", 4, 5, Keep),
        judged("nobody can count any more", u64::MAX, u64::MAX, Keep),
    ]
}

fn session_check() -> Vec<KnownAnswer> {
    const MINUTE: u64 = 60 * 1000;
    let session = |started_at, last_used, generation| {
        Some(SessionFacts {
            started_at,
            last_used,
            generation,
        })
    };
    let account = |is_enabled, generation| {
        Some(AccountFacts {
            is_enabled,
            generation,
        })
    };
    let case = |name, session, account, now, decision| {
        let facts = RequestFacts {
            session,
            account,
            provider: None,
            is_change: false,
            is_from_our_page: false,
            needs_admin: false,
            is_admin: false,
            now,
        };
        known::<SessionCheck>(name, facts, decision)
    };
    let change = |name, session, is_from_our_page, decision| {
        let facts = RequestFacts {
            session,
            account: account(true, 0),
            provider: None,
            is_change: true,
            is_from_our_page,
            needs_admin: false,
            is_admin: false,
            now: 0,
        };
        known::<SessionCheck>(name, facts, decision)
    };
    // The session is used all the time.
    let from_provider = |name, lets_in, minutes, is_silent, is_change, decision| {
        let now = minutes * MINUTE;
        let facts = RequestFacts {
            session: session(0, now, 0),
            account: account(true, 0),
            provider: Some(ProviderFacts {
                lets_in,
                confirmed_at: 0,
                is_silent,
            }),
            is_change,
            is_from_our_page: false,
            needs_admin: false,
            is_admin: false,
            now,
        };
        known::<SessionCheck>(name, facts, decision)
    };
    let for_admins = |name, is_admin, decision| {
        let facts = RequestFacts {
            session: session(0, 0, 0),
            account: account(true, 0),
            provider: None,
            is_change: true,
            is_from_our_page: true,
            needs_admin: true,
            is_admin,
            now: 0,
        };
        known::<SessionCheck>(name, facts, decision)
    };
    use RequestDecision::{AdminsOnly, AskProvider, ForeignPage, Pass, PassAndNote, SignIn};
    let new = || session(0, 0, 0);
    let enabled = || account(true, 0);
    vec![
        for_admins("an admin", true, Pass),
        for_admins("somebody else", false, AdminsOnly),
        from_provider("just confirmed", true, 59, false, false, Pass),
        from_provider("to confirm", true, 60, false, false, AskProvider),
        from_provider(
            "to confirm after long",
            true,
            130,
            false,
            false,
            AskProvider,
        ),
        from_provider("a silent provider", true, 129, true, false, Pass),
        from_provider("silent for too long", true, 130, true, false, SignIn),
        from_provider("not let in any more", false, 0, false, false, SignIn),
        from_provider("not let in, and silent", false, 0, true, false, SignIn),
        from_provider(
            "another page, unconfirmed",
            true,
            15,
            false,
            true,
            ForeignPage,
        ),
        case("a new session", new(), enabled(), 0, Pass),
        case("no session", None, enabled(), 0, SignIn),
        case("no account", new(), None, 0, SignIn),
        case("disabled", new(), account(false, 0), 0, SignIn),
        case("ended", new(), account(true, 1), 0, SignIn),
        case(
            "a number from later",
            session(0, 0, 2),
            account(true, 1),
            0,
            SignIn,
        ),
        case("just noted", new(), enabled(), 5 * MINUTE - 1, Pass),
        case(
            "noted a while ago",
            new(),
            enabled(),
            5 * MINUTE,
            PassAndNote,
        ),
        case(
            "almost unused for too long",
            new(),
            enabled(),
            60 * MINUTE - 1,
            PassAndNote,
        ),
        case("unused for too long", new(), enabled(), 60 * MINUTE, SignIn),
        case(
            "almost too old",
            session(0, 720 * MINUTE - 1, 0),
            enabled(),
            720 * MINUTE - 1,
            Pass,
        ),
        case(
            "too old, although it is used",
            session(0, 720 * MINUTE, 0),
            enabled(),
            720 * MINUTE,
            SignIn,
        ),
        case("the clock went back", session(9, 9, 0), enabled(), 5, Pass),
        change("a change from our page", new(), true, Pass),
        change("a change from another page", new(), false, ForeignPage),
        change("a change without a session", None, true, SignIn),
        change("another page without a session", None, false, SignIn),
    ]
}

fn one_time_code() -> Vec<KnownAnswer> {
    let case = |name, now, is_used, is_right, decision| {
        let facts = CodeFacts {
            now,
            expires_at: 10,
            is_used,
            is_right,
        };
        known::<OneTimeCode>(name, facts, decision)
    };
    use CodeDecision::{Refuse, Use};
    vec![
        case("a good code", 9, false, true, Use),
        case("too late", 10, false, true, Refuse),
        case("used before", 9, true, true, Refuse),
        case("somebody else has it", 9, false, false, Refuse),
        case("everything is wrong", 11, true, false, Refuse),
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

fn model_selection() -> Vec<KnownAnswer> {
    let good = ModelCandidate {
        enabled: true,
        may_receive_log_content: true,
        has_structured_output: true,
        has_tool_use: true,
        is_down: false,
        context_limit_tokens: 1000,
        input_microusd_per_million_tokens: 2_000_000,
        output_microusd_per_million_tokens: 10_000_000,
    };
    let off = ModelCandidate {
        enabled: false,
        ..good.clone()
    };
    let no_logs = ModelCandidate {
        may_receive_log_content: false,
        ..good.clone()
    };
    let no_tools = ModelCandidate {
        has_tool_use: false,
        ..good.clone()
    };
    let no_structure = ModelCandidate {
        has_structured_output: false,
        ..good.clone()
    };
    let small = ModelCandidate {
        context_limit_tokens: 999,
        ..good.clone()
    };
    let down = ModelCandidate {
        is_down: true,
        ..good.clone()
    };
    let cheap = ModelCandidate {
        output_microusd_per_million_tokens: 0,
        ..good.clone()
    };
    // 900 tokens for 2 microdollars each and 100 for 10 each.
    let price = 2800;
    let case = |name, task, max_cost_microusd, models: &[&ModelCandidate], decision| {
        let facts = ModelFacts {
            task,
            input_tokens: 900,
            output_tokens: 100,
            max_cost_microusd,
            models: models.iter().map(|&model| model.clone()).collect(),
        };
        known::<ModelSelection>(name, facts, decision)
    };
    let first = ModelDecision::Use { index: 0 };
    let second = ModelDecision::Use { index: 1 };
    use ModelDecision::{AllDown, NoUsableModel, TooExpensive};
    use Task::{DraftAlertPayload, GroupReview, InvestigateSimple};
    vec![
        case(
            "the primary, for exactly the limit",
            GroupReview,
            price,
            &[&good, &good],
            first.clone(),
        ),
        case(
            "the primary is down",
            GroupReview,
            price,
            &[&down, &good],
            second.clone(),
        ),
        case(
            "the primary is disabled",
            GroupReview,
            price,
            &[&off, &good],
            second.clone(),
        ),
        case(
            "only the fallback is cheap enough",
            GroupReview,
            price - 1,
            &[&good, &cheap],
            second,
        ),
        case(
            "no model is assigned",
            GroupReview,
            price,
            &[],
            NoUsableModel,
        ),
        case(
            "a model that may not see logs",
            GroupReview,
            price,
            &[&no_logs],
            NoUsableModel,
        ),
        case(
            "a payload has nothing from a log",
            DraftAlertPayload,
            price,
            &[&no_logs],
            first.clone(),
        ),
        case(
            "a review calls no tools",
            GroupReview,
            price,
            &[&no_tools],
            first.clone(),
        ),
        case(
            "an investigation calls tools",
            InvestigateSimple,
            price,
            &[&no_tools],
            NoUsableModel,
        ),
        case(
            "a review needs a given form",
            GroupReview,
            price,
            &[&no_structure],
            NoUsableModel,
        ),
        case(
            "an investigation needs none",
            InvestigateSimple,
            price,
            &[&no_structure],
            first,
        ),
        case(
            "one token too many",
            GroupReview,
            price,
            &[&small],
            NoUsableModel,
        ),
        case(
            "a microdollar too much",
            GroupReview,
            price - 1,
            &[&good, &off],
            TooExpensive,
        ),
        case(
            "the only usable model is down",
            GroupReview,
            price,
            &[&down, &off],
            AllDown,
        ),
    ]
}

fn silence_check() -> Vec<KnownAnswer> {
    use SilenceDecision::{Begins, GoesOn, NotSilent};
    let case = |name, now, last_seen, is_retired, silence, decision| {
        let facts = SilenceFacts {
            now,
            last_seen,
            limit: 100,
            is_retired,
            silence,
        };
        known::<SilenceCheck>(name, facts, decision)
    };
    let noted = |noticed_at, is_told| {
        Some(NotedSilence {
            noticed_at,
            is_told,
        })
    };
    vec![
        case(
            "silent for exactly the limit",
            600,
            500,
            false,
            None,
            Begins,
        ),
        case("silent for less", 599, 500, false, None, NotSilent),
        case("a retired machine", 600, 500, true, None, NotSilent),
        case(
            "a machine that retires while it is silent",
            600,
            500,
            true,
            noted(600, false),
            NotSilent,
        ),
        case("still silent", 900, 500, false, noted(600, true), GoesOn),
        case("back again", 900, 850, false, noted(600, true), NotSilent),
        case(
            "back again, but nobody was told",
            900,
            850,
            false,
            noted(600, false),
            GoesOn,
        ),
        case(
            "a log that arrived before the silence was noticed",
            900,
            600,
            false,
            noted(600, true),
            GoesOn,
        ),
        case(
            "back again and silent again",
            900,
            700,
            false,
            noted(600, true),
            Begins,
        ),
        case("the clock is behind", 0, 500, false, None, NotSilent),
        case(
            "the largest numbers do not overflow",
            u64::MAX,
            u64::MAX,
            false,
            None,
            NotSilent,
        ),
    ]
}

fn query_route() -> Vec<KnownAnswer> {
    use FileFacts::{HasNothing, HasSomething, NotIndexed};
    let case = |name, files: &[FileFacts], reads: &[bool]| {
        let facts = RouteFacts {
            files: files.to_vec(),
        };
        let reads = reads.to_vec();
        known::<QueryRoute>(name, facts, RouteDecision { reads })
    };
    vec![
        case("no file", &[], &[]),
        case(
            "only what is known to have nothing is skipped",
            &[NotIndexed, HasNothing, HasSomething, HasNothing, NotIndexed],
            &[true, false, true, false, true],
        ),
    ]
}

fn table_change() -> Vec<KnownAnswer> {
    use ChangeDecision::{Conflict, Damaged, NumberIsTaken, Write};
    use ManifestFate::{Drop, Keep, Rewrite};
    let manifest = |(live, leaving)| ManifestFacts { live, leaving };
    let facts = |manifests: &[(u32, u32)]| ChangeFacts {
        base: 7,
        head: 7,
        new_snapshot: 9,
        last_sequence: 2,
        last_updated: 100,
        now: 200,
        known_metadata_files: 3,
        snapshots: vec![5, 7],
        manifests: manifests.iter().copied().map(manifest).collect(),
    };
    let plan = |time, forgotten, manifests: &[ManifestFate]| {
        Write(SnapshotPlan {
            sequence: 3,
            time,
            forgotten,
            manifests: manifests.to_vec(),
        })
    };
    let empty = ChangeFacts {
        base: 0,
        head: 0,
        last_sequence: 0,
        snapshots: Vec::new(),
        ..facts(&[])
    };
    let first = Write(SnapshotPlan {
        sequence: 1,
        time: 200,
        forgotten: 0,
        manifests: Vec::new(),
    });
    let with = |change: fn(&mut ChangeFacts)| {
        let mut facts = facts(&[]);
        change(&mut facts);
        facts
    };
    let case = known::<TableChange>;
    vec![
        case("the first snapshot", empty, first),
        case(
            "each manifest has its fate",
            facts(&[(3, 0), (0, 0), (3, 1), (2, 2)]),
            plan(200, 0, &[Keep, Drop, Rewrite, Rewrite]),
        ),
        case("somebody else was faster", with(|it| it.base = 5), Conflict),
        case(
            "the number is taken",
            with(|it| it.new_snapshot = 5),
            NumberIsTaken,
        ),
        case(
            "0 is no number",
            with(|it| it.new_snapshot = 0),
            NumberIsTaken,
        ),
        case(
            "a number that Iceberg cannot write",
            with(|it| it.new_snapshot = 1 << 63),
            NumberIsTaken,
        ),
        case("more files leave than there are", facts(&[(1, 2)]), Damaged),
        case(
            "the last sequence number",
            with(|it| it.last_sequence = (1 << 63) - 1),
            Damaged,
        ),
        case(
            "the clock went back",
            with(|it| it.now = 50),
            plan(100, 0, &[]),
        ),
        case(
            "21 older metadata files",
            with(|it| it.known_metadata_files = 21),
            plan(200, 1, &[]),
        ),
    ]
}

fn row_search() -> Vec<KnownAnswer> {
    let bounds = |lowest: &str, highest: &str| KeyBounds {
        are_known: true,
        lowest: lowest.into(),
        highest: highest.into(),
    };
    let unknown = KeyBounds {
        are_known: false,
        ..bounds("", "")
    };
    let case = |name, wanted: &[&str], files: &[KeyBounds], reads: &[bool]| {
        let facts = SearchFacts {
            wanted: wanted.iter().map(|text| (*text).into()).collect(),
            files: files.to_vec(),
        };
        let reads = reads.to_vec();
        known::<RowSearch>(name, facts, SearchDecision { reads })
    };
    let files = [
        bounds("a", "c"),
        bounds("ca", "cz"),
        bounds("c", "c"),
        bounds("d", "e"),
        unknown,
    ];
    vec![
        case("no file", &["a"], &[], &[]),
        case("nothing is wanted", &[], &files, &[false; 5]),
        case(
            "a bound is inside",
            &["c"],
            &files,
            &[true, false, true, false, true],
        ),
        case(
            "one of several",
            &["zz", "cab"],
            &files,
            &[false, true, false, false, true],
        ),
        case(
            "letters beyond ASCII",
            &["\u{e9}"],
            &[bounds("a", "z"), bounds("a", "\u{10ffff}")],
            &[false, true],
        ),
    ]
}

fn merge_choice() -> Vec<KnownAnswer> {
    let case = |name, files: &[(u32, u64)], (start, count)| {
        let files = files.iter().copied();
        let facts = MergeFacts {
            small_bytes: 10,
            most_bytes: 20,
            least_files: 3,
            files: files
                .map(|(partition, bytes)| MergeCandidate { partition, bytes })
                .collect(),
        };
        known::<MergeChoice>(name, facts, MergeDecision { start, count })
    };
    vec![
        case("no file", &[], (0, 0)),
        case("too few files", &[(1, 1), (1, 1)], (0, 0)),
        case("just enough", &[(1, 1), (1, 1), (1, 1)], (0, 3)),
        case(
            "partitions stay apart",
            &[(1, 1), (1, 1), (2, 1), (2, 2), (2, 3), (3, 1)],
            (2, 3),
        ),
        case(
            "a large file ends a run",
            &[(1, 1), (1, 2), (1, 3), (1, 10)],
            (0, 3),
        ),
        case(
            "no more than fits into the memory",
            &[(1, 5), (1, 6), (1, 9), (1, 9)],
            (0, 3),
        ),
        case("too large together", &[(1, 9), (1, 9), (1, 9)], (0, 0)),
    ]
}

fn slow_attack() -> Vec<KnownAnswer> {
    use SlowAttackDecision::{Found, Nothing, Tell};
    let enough = SlowAttackFacts {
        now: 1000,
        signals: 5,
        least_signals: 5,
        rules: 3,
        least_rules: 3,
        pause: 100,
        is_common: false,
        finding: None,
    };
    let noted = |found_at, is_told| Some(NotedFinding { found_at, is_told });
    let case = known::<SlowAttackRule>;
    vec![
        case("just enough signals and rules", enough.clone(), Found),
        case(
            "one signal too few",
            SlowAttackFacts {
                signals: 4,
                ..enough.clone()
            },
            Nothing,
        ),
        case(
            "one rule too few",
            SlowAttackFacts {
                signals: 500,
                rules: 2,
                ..enough.clone()
            },
            Nothing,
        ),
        case(
            "a common entity",
            SlowAttackFacts {
                is_common: true,
                ..enough.clone()
            },
            Nothing,
        ),
        case(
            "found shortly before",
            SlowAttackFacts {
                finding: noted(901, true),
                ..enough.clone()
            },
            Nothing,
        ),
        case(
            "found exactly the pause before",
            SlowAttackFacts {
                finding: noted(900, true),
                ..enough.clone()
            },
            Found,
        ),
        case(
            "nobody was told, and the signals are gone by now",
            SlowAttackFacts {
                signals: 0,
                rules: 0,
                is_common: true,
                finding: noted(500, false),
                ..enough.clone()
            },
            Tell,
        ),
        case(
            "the clock went back",
            SlowAttackFacts {
                finding: noted(u64::MAX, true),
                ..enough
            },
            Nothing,
        ),
    ]
}

fn lateness_check() -> Vec<KnownAnswer> {
    use LatenessDecision::{CatchesUp, FallsBehind, IsCurrent, SameGap, TooEarly, Varies};
    let case = |name, gaps: &[u64], decision| {
        let facts = LatenessFacts {
            limit: 60,
            least_hours: 3,
            step: 10,
            gaps: gaps.to_vec(),
        };
        known::<LatenessCheck>(name, facts, decision)
    };
    vec![
        case("nothing was sent", &[], IsCurrent),
        case("it was current once", &[500, 59, 500], IsCurrent),
        case("just late in each hour", &[60, 60, 60], SameGap),
        case("late in too few hours", &[500, 500], TooEarly),
        case("a clock that is wrong", &[120, 129, 111, 120], SameGap),
        case("it sends too slowly", &[100, 105, 110], FallsBehind),
        case("it was offline and catches up", &[900, 600, 890], CatchesUp),
        case("it sends in batches", &[100, 300, 109], Varies),
    ]
}

fn copies_wanted() -> Vec<KnownAnswer> {
    let usual = CopiesFacts {
        waiting: 0,
        in_work: 0,
        wanted: 8,
        running: 8,
        most: 100,
        calm: 0,
        shrink_after: 60,
        rest_after: 600,
    };
    let case = |name, facts, copies| known::<CopiesChoice>(name, facts, CopiesDecision { copies });
    let work = |waiting, in_work, wanted| CopiesFacts {
        waiting,
        in_work,
        wanted,
        running: wanted,
        ..usual
    };
    let calm = |calm, wanted| CopiesFacts {
        calm,
        ..work(0, 0, wanted)
    };
    vec![
        case("nothing to do and nobody there", work(0, 0, 0), 0),
        case("the first work", work(1, 0, 0), 1),
        case("work whose copy is gone", work(0, 1, 0), 1),
        case("more waits than is in work", work(9, 8, 8), 16),
        case("as much waits as is in work", work(8, 8, 8), 8),
        case("less waits than there are copies", work(7, 0, 8), 8),
        case(
            "one copy has not started yet",
            CopiesFacts {
                running: 7,
                ..work(900, 8, 8)
            },
            8,
        ),
        case("twice would be too many", work(900, 8, 60), 100),
        case(
            "no copies are allowed",
            CopiesFacts {
                most: 0,
                ..work(9, 0, 0)
            },
            0,
        ),
        case("just before it is calm for long enough", calm(59, 8), 8),
        case("calm for long enough", calm(60, 8), 6),
        case("calm with three copies", calm(60, 3), 2),
        case("calm with one copy", calm(599, 1), 1),
        case("the last copy can go", calm(600, 1), 0),
        case(
            "the last copy still works",
            CopiesFacts {
                in_work: 1,
                ..calm(600, 1)
            },
            1,
        ),
        case(
            "twice does not fit into 64 bits",
            CopiesFacts {
                most: u64::MAX,
                ..work(u64::MAX, 0, u64::MAX - 1)
            },
            u64::MAX,
        ),
    ]
}

fn look_check() -> Vec<KnownAnswer> {
    use LookDecision::{Look, Skip};
    let facts = LookFacts {
        at_least: 5,
        counting: 5,
        completing: 1,
        is_every_event_counted: true,
        is_reported: false,
    };
    let case = |name, facts, answer| known::<LookCheck>(name, facts, answer);
    vec![
        case("there can be a match", facts, Look),
        case(
            "one is missing",
            LookFacts {
                counting: 4,
                ..facts
            },
            Skip,
        ),
        case(
            "nothing completes it",
            LookFacts {
                completing: 0,
                ..facts
            },
            Skip,
        ),
        case(
            "one is missing, but not all were counted",
            LookFacts {
                counting: 4,
                is_every_event_counted: false,
                ..facts
            },
            Look,
        ),
        case(
            "everybody knows",
            LookFacts {
                is_reported: true,
                ..facts
            },
            Skip,
        ),
        case(
            "very many",
            LookFacts {
                at_least: u32::MAX,
                counting: u64::MAX,
                completing: u64::MAX,
                ..facts
            },
            Look,
        ),
    ]
}

fn spending_limit() -> Vec<KnownAnswer> {
    use LimitDecision::{GoOn, Pause};
    let case = |name, daily_limit, last_day, spent, answer| {
        let facts = LimitFacts {
            daily_limit,
            today: 20_260_115,
            last_day,
            spent,
        };
        known::<SpendingLimitRule>(name, facts, answer)
    };
    let today = 20_260_115;
    vec![
        case("nobody wants a limit", None, today, u64::MAX, GoOn),
        case("just below the limit", Some(100), today, 99, GoOn),
        case("at the limit", Some(100), today, 100, Pause),
        case("far above the limit", Some(1), today, u64::MAX, Pause),
        case("the day is over", Some(100), today - 1, 500, GoOn),
        case("a clock is ahead", Some(100), today + 1, 500, Pause),
        case("nothing was ever spent", Some(100), 0, 0, GoOn),
    ]
}

fn volume_check() -> Vec<KnownAnswer> {
    use VolumeDecision::{Drop, Nothing, Surge, Tell};
    let facts = |logs, usual: &[u64]| VolumeFacts {
        now: 1000,
        logs,
        least_logs: 100,
        factor: 3,
        least_days: 3,
        pause: 50,
        usual: usual.to_vec(),
        finding: None,
    };
    let after = |found_at, is_told, facts| VolumeFacts {
        finding: Some(NotedFinding { found_at, is_told }),
        ..facts
    };
    let case = known::<VolumeCheck>;
    let usual = &[300, 600, 900];
    vec![
        case("as many logs as usual", facts(500, usual), Nothing),
        case(
            "just under a third of the quietest day",
            facts(99, usual),
            Drop,
        ),
        case("a third of the quietest day", facts(100, usual), Nothing),
        case("no logs at all", facts(0, usual), Drop),
        case("one day was as quiet", facts(0, &[300, 0, 900]), Nothing),
        case(
            "one day had hardly enough logs",
            facts(0, &[100, 100, 100]),
            Drop,
        ),
        case(
            "one day had too few logs to compare",
            facts(0, &[300, 99, 900]),
            Nothing,
        ),
        case(
            "just over three times the busiest day",
            facts(2701, usual),
            Surge,
        ),
        case("three times the busiest day", facts(2700, usual), Nothing),
        case(
            "enough logs after days with none",
            facts(100, &[0, 0, 0]),
            Surge,
        ),
        case(
            "a few logs after days with none",
            facts(99, &[0, 0, 0]),
            Nothing,
        ),
        case(
            "a source that is not known for long",
            facts(0, &[300, 600]),
            Nothing,
        ),
        case(
            "more days than needed",
            facts(0, &[300, 600, 900, 300]),
            Drop,
        ),
        case(
            "a product of more than 64 bits",
            facts(u64::MAX, usual),
            Surge,
        ),
        case(
            "found shortly before",
            after(951, true, facts(0, usual)),
            Nothing,
        ),
        case(
            "found exactly the pause before",
            after(950, true, facts(0, usual)),
            Drop,
        ),
        case(
            "nobody was told, and all is as usual by now",
            after(1, false, facts(500, &[])),
            Tell,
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
        record_marking(),
        case_status(),
        session_check(),
        one_time_code(),
        parser_promotion(),
        model_selection(),
        inbox_cleanup(),
        silence_check(),
        slow_attack(),
        volume_check(),
        lateness_check(),
        copies_wanted(),
        spending_limit(),
        look_check(),
        query_route(),
        table_change(),
        row_search(),
        merge_choice(),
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
        question: (
            None::<ParserVersion>,
            ParserVersion {
                parser_id: "p".into(),
                promotion_seq: 3,
            },
        ),
    };
    let expected = [
        &[24, 0, 0, 0][..],        // length of what follows
        &[1, 0],                   // protocol_version
        &[2, 1, 0, 0, 0, 0, 0, 0], // request_id
        &[0],                      // nothing
        &[1, 0, 0, 0, b'p'],       // parser_id
        &[3, 0, 0, 0, 0, 0, 0, 0], // promotion_seq
    ]
    .concat();
    assert_eq!(encode_message(&request).unwrap(), expected);
}

#[test]
fn damaged_messages_are_refused() {
    let reply = Reply {
        request_id: 1,
        body: ReplyBody::Answer(RetentionDecision::Delete),
    };
    let bytes = encode_message(&reply).unwrap()[LENGTH_PREFIX_BYTES..].to_vec();
    let decode = |bytes: &[u8]| decode_message::<Reply<RetentionDecision>>(bytes);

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
    check_stand_in(&UnverifiedInboxCleanup, inbox_cleanup()).await;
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
