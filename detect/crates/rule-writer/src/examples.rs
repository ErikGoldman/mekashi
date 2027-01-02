use detect::{RuleTest, RuleTests, TestEvent, TestOutcome, TestResult, fields_of};
use parsers::LogReader;
use serde::Deserialize;
use siem_contracts::{Result, Timestamp};

const MAX_SHOWN_CHARACTERS: usize = 3_000;

/// A test as a model writes it, with raw logs. The parser makes the events of the test from them, so that a model cannot make up
/// fields that no log gives.
#[derive(Clone, Debug, Deserialize)]
pub(crate) struct Example {
    what: String,
    logs: Vec<ExampleLog>,
    gives_signal: bool,
}

#[derive(Clone, Debug, Deserialize)]
struct ExampleLog {
    log: String,
    times: usize,
}

/// The inner error is for the model.
pub(crate) async fn tests_from(
    examples: &[Example],
    reader: &LogReader,
    now: &Timestamp,
) -> Result<std::result::Result<RuleTests, String>> {
    let mut tests = RuleTests::default();
    for example in examples {
        let mut events = Vec::new();
        for ExampleLog { log, times } in &example.logs {
            let read = match reader.read(&[log], now).await? {
                Ok(read) => read,
                Err(problem) => {
                    let what = &example.what;
                    let problem = format!("example ({what}): the parser cannot read it: {problem}");
                    return Ok(Err(problem));
                }
            };
            events.extend(read.iter().map(|event| TestEvent {
                fields: fields_of(event),
                times: *times,
            }));
        }
        let kind = match example.gives_signal {
            true => &mut tests.finds,
            false => &mut tests.ignores,
        };
        kind.push(RuleTest {
            about: example.what.clone(),
            events,
        });
    }
    for (kind, tests) in [(true, &tests.finds), (false, &tests.ignores)] {
        if tests.is_empty() {
            return Ok(Err(format!(
                "no example has gives_signal {kind}, and the rule needs both kinds"
            )));
        }
    }
    Ok(Ok(tests))
}

/// For the model. None if the rule passes all tests. The results are in the order of the tests.
pub(crate) fn first_failure(tests: &RuleTests, results: &[TestResult]) -> Option<String> {
    let tests = tests.finds.iter().chain(&tests.ignores);
    let (test, failed) = tests.zip(results).find(|(_, result)| !result.is_passed())?;
    let about = &failed.about;
    Some(match &failed.outcome {
        TestOutcome::Passed => return None,
        TestOutcome::Invalid { problem } => format!("example ({about}): {problem}"),
        TestOutcome::Wrong { signals } => {
            let first = test.events.first().map(|it| it.fields.to_string());
            let first: String = first
                .iter()
                .flat_map(|it| it.chars())
                .take(MAX_SHOWN_CHARACTERS)
                .collect();
            format!(
                "example ({about}): the rule gives {signals} signals, and gives_signal is {}. Its first event is {first}",
                failed.should_find
            )
        }
    })
}
