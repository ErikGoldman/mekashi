use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

use detect::{starter_rules, starter_tests};
use serde_json::Value;

use crate::rule_tests::failures;

/// The names of the JSON files in a folder, without the ending.
fn names_in(folder: &Path) -> BTreeSet<String> {
    let files = fs::read_dir(folder).unwrap();
    let paths = files.map(|file| file.unwrap().path());
    let json = paths.filter(|path| path.extension().is_some_and(|ending| ending == "json"));
    json.map(|path| path.file_stem().unwrap().to_str().unwrap().to_owned())
        .collect()
}

#[test]
fn every_file_is_a_starter_rule_with_tests_of_both_kinds() {
    let rules = starter_rules();
    let ids: BTreeSet<String> = rules.iter().map(|rule| rule.rule_id.to_string()).collect();
    assert_eq!(ids.len(), rules.len());
    let folder = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../rules");
    assert_eq!(names_in(&folder), ids);
    assert_eq!(names_in(&folder.join("tests")), ids);
    for (rule_id, tests) in starter_tests() {
        let has_both = !tests.finds.is_empty() && !tests.ignores.is_empty();
        assert!(has_both, "{rule_id}");
    }
}

#[tokio::test]
async fn every_starter_rule_passes_its_tests() {
    let tests = starter_tests();
    for rule in starter_rules() {
        let failed = failures(&rule, &tests[&rule.rule_id]).await;
        assert!(failed.is_empty(), "{}: {failed:#?}", rule.rule_id);
    }
}

/// A rule could otherwise pass with fields that no log gives. A parser may give more of them, and nothing has to change here.
#[test]
fn the_starter_parsers_give_all_fields_of_the_tests() {
    let samples =
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../../parsers/starter/samples");
    let tests = starter_tests();
    for rule in starter_rules() {
        let file = samples.join(format!("{}.json", rule.source_id.as_str()));
        let samples: Value = serde_json::from_str(&fs::read_to_string(file).unwrap()).unwrap();
        let samples = samples.as_array().unwrap().iter();
        let given: Vec<&Value> = samples
            .flat_map(|it| it["events"].as_array().unwrap())
            .collect();
        let tests = &tests[&rule.rule_id];
        for test in tests.finds.iter().chain(&tests.ignores) {
            for event in &test.events {
                let is_given = given.iter().any(|it| contains(it, &event.fields));
                assert!(is_given, "{}: {}", rule.rule_id, test.about);
            }
        }
    }
}

fn contains(given: &Value, wanted: &Value) -> bool {
    match (given, wanted) {
        (Value::Object(given), Value::Object(wanted)) => {
            let has = |(name, value): (&String, &Value)| {
                given.get(name).is_some_and(|it| contains(it, value))
            };
            wanted.iter().all(has)
        }
        _ => given == wanted,
    }
}
