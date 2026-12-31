use std::collections::BTreeMap;
use std::num::NonZeroU32;

use serde::Deserialize;
use serde_json::Value;

use super::log_source::LogSource;
use super::{NotImported, Result, Search, not_supported, read};
use crate::condition::Condition;
use crate::rule::Earlier;

/// A trial looks at one day, so it could say nothing about a longer window.
const MAX_WINDOW_SECONDS: u32 = 24 * 60 * 60;

/// Says how many events of another rule are a match.
#[derive(Deserialize)]
struct Document {
    correlation: Correlation,
    #[serde(default)]
    generate: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
struct Correlation {
    #[serde(rename = "type")]
    kind: String,
    rules: Vec<String>,
    #[serde(default)]
    group_by: Vec<String>,
    timespan: String,
    condition: BTreeMap<String, u32>,
    aliases: Option<Value>,
    #[serde(default)]
    generate: bool,
}

pub(super) struct Counting {
    pub window_seconds: NonZeroU32,
    pub after: Earlier,
}

/// `counts` is the condition of the rule that `search` belongs to.
pub(super) fn read_counting(
    document: Value,
    search: &Search,
    counts: Condition,
    source: &LogSource,
) -> Result<Counting> {
    let Document {
        correlation,
        generate,
    } = read(document)?;
    if correlation.kind != "event_count" {
        let kind = correlation.kind;
        return Err(not_supported(&format!("a correlation of type `{kind}`")));
    }
    if correlation.aliases.is_some() {
        return Err(not_supported("`aliases`"));
    }
    if generate || correlation.generate {
        return Err(not_supported("`generate`. Save the inner rule on its own"));
    }
    let [counted] = &correlation.rules[..] else {
        return Err(not_supported("a correlation of several rules"));
    };
    if ![&search.name, &search.id].contains(&&Some(counted.clone())) {
        let missing = format!("the correlation is about `{counted}`, which is not here");
        return Err(NotImported::Form(missing));
    }
    let same = correlation.group_by.iter();
    let same = same.map(|field| source.places_of(field));
    Ok(Counting {
        window_seconds: read_timespan(&correlation.timespan)?,
        after: Earlier {
            at_least: events_before_the_last(&correlation.condition)?,
            counts,
            same: same.collect::<Result<_>>()?,
        },
    })
}

fn read_timespan(text: &str) -> Result<NonZeroU32> {
    let unknown = || NotImported::Form(format!("`{text}` is not a time span such as 10m"));
    let unit = text.chars().last().ok_or_else(unknown)?;
    let seconds = match unit {
        's' => 1,
        'm' => 60,
        'h' => 60 * 60,
        'd' => 24 * 60 * 60,
        _ => return Err(unknown()),
    };
    let number = text.strip_suffix(unit).unwrap_or_default();
    let number: NonZeroU32 = number.parse().map_err(|_| unknown())?;
    let seconds = number.checked_mul(NonZeroU32::new(seconds).expect("a unit is not zero"));
    seconds
        .filter(|seconds| seconds.get() <= MAX_WINDOW_SECONDS)
        .ok_or_else(|| not_supported("a time span of more than a day"))
}

/// The last of the events completes the match.
fn events_before_the_last(condition: &BTreeMap<String, u32>) -> Result<NonZeroU32> {
    let mut parts = condition
        .iter()
        .map(|(name, count)| (name.as_str(), *count));
    let before = match (parts.next(), parts.next()) {
        (Some(("gte", count)), None) => count.saturating_sub(1),
        (Some(("gt", count)), None) => count,
        _ => return Err(not_supported("a count without `gte` or `gt` alone")),
    };
    NonZeroU32::new(before).ok_or_else(|| not_supported("a count of fewer than two events"))
}
