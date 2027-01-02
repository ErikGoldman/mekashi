use std::collections::BTreeMap;

use detect::{fields_in, logsource_for_sigma};
use serde_json::{Value, json};
use siem_contracts::SourceId;

const MAX_TITLE_CHARACTERS: usize = 80;

/// A rule for the events that have all of these texts, for a person to go on with. None if a rule cannot name the fields with them.
pub(crate) fn start_of_rule(
    source_id: &SourceId,
    title: &str,
    event: &Value,
    telling_values: &[String],
) -> Option<String> {
    let logsource = logsource_for_sigma(source_id)?;
    let fields = fields_in(source_id, event);
    let mut searches = BTreeMap::new();
    for telling in telling_values {
        // They mean something else in a rule.
        if telling.contains(['*', '?', '\\']) {
            return None;
        }
        let named = |is_whole: bool| {
            fields.iter().find_map(|field| {
                let (name, value) = (field.name.as_ref()?, field.example.as_ref()?.as_str()?);
                match is_whole {
                    true => (value == telling).then(|| name.clone()),
                    false => value
                        .contains(telling.as_str())
                        .then(|| format!("{name}|contains")),
                }
            })
        };
        searches.insert(named(true).or_else(|| named(false))?, telling);
    }
    if searches.is_empty() {
        return None;
    }
    let title: String = title.split_whitespace().collect::<Vec<_>>().join(" ");
    let title: String = title.chars().take(MAX_TITLE_CHARACTERS).collect();
    // JSON is YAML too, so no text can end its own line.
    let searches = searches
        .iter()
        .map(|(name, text)| format!("    {}: {}\n", json!(name), json!(text)));
    Some(format!(
        "title: {}\nid: {}\nlevel: medium\nlogsource: {logsource}\ndetection:\n  selection:\n{}  condition: selection\n",
        json!(title),
        id_from(&title),
        searches.collect::<String>()
    ))
}

fn id_from(title: &str) -> String {
    let title = title.to_ascii_lowercase();
    let words = title.split(|c: char| !c.is_ascii_alphanumeric());
    let words: Vec<&str> = words.filter(|it| !it.is_empty()).take(6).collect();
    format!("new-{}", words.join("-"))
}
