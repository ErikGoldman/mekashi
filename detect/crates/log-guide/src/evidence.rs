use std::collections::BTreeSet;

use serde::Serialize;
use serde_json::Value;
use siem_contracts::WebPage;
use url::Url;

use crate::proposal::{FoundLog, NamedPage};

/// How sure it is that a source really sends such a log. This code decides it, and not the model.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Trust {
    /// An official page says what happens in the words of the log, and every field is known.
    Documented,
    /// Some page does, but it is not official, or some field is on none of them.
    Partly,
    /// The model may have made it up.
    Guess,
}

#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct Evidence {
    pub trust: Trust,
    pub references: Vec<Reference>,
    /// Names of fields that are neither on an opened page nor in our parser and samples.
    pub unknown_fields: Vec<String>,
    /// Texts in the log that are on none of the opened pages, such as names and addresses.
    pub made_up_values: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct Reference {
    pub url: String,
    pub title: String,
    pub quote: String,
    pub is_official: bool,
    /// The provider opened the page, and the quote is on it and names what happens.
    pub is_confirmed: bool,
}

pub(crate) struct Sources<'a> {
    /// That the provider opened.
    pub pages: &'a [WebPage],
    /// Our parser and our samples. A field in them exists.
    pub ours: &'a str,
    pub official_sites: &'a [String],
}

pub(crate) fn check(found: &FoundLog, sources: &Sources) -> Evidence {
    let parts = Parts::of(&found.log);
    let telling: Vec<&str> = found.telling_values.iter().map(String::as_str).collect();
    let is_about_the_log = !telling.is_empty()
        && telling
            .iter()
            .all(|it| !it.trim().is_empty() && parts.have(it));

    let named = found.references.iter();
    let references: Vec<Reference> = named.map(|it| confirm(it, &telling, sources)).collect();
    let texts_of = |only_official: bool| {
        let confirmed = references
            .iter()
            .filter(|it| it.is_confirmed && (it.is_official || !only_official));
        let pages = confirmed.filter_map(|it| page_at(&it.url, sources.pages));
        pages.map(|page| plain(&page.text)).collect::<Vec<_>>()
    };
    let all_told_on = |texts: &[String]| {
        is_about_the_log
            && telling
                .iter()
                .all(|it| texts.iter().any(|text| mentions(text, it)))
    };

    let opened: Vec<String> = sources.pages.iter().map(|page| plain(&page.text)).collect();
    let is_opened = |text: &str| opened.iter().any(|page| mentions(page, text));
    let ours = plain(sources.ours);
    let unknown = |name: &&String| !is_opened(name) && !mentions(&ours, name);
    let unknown_fields: Vec<String> = parts.fields.iter().filter(unknown).cloned().collect();
    let made_up = |value: &&String| !is_opened(value);
    let made_up_values = parts.values.iter().filter(made_up).cloned().collect();

    let trust = if all_told_on(&texts_of(true)) && unknown_fields.is_empty() {
        Trust::Documented
    } else if all_told_on(&texts_of(false)) {
        Trust::Partly
    } else {
        Trust::Guess
    };
    Evidence {
        trust,
        references,
        unknown_fields,
        made_up_values,
    }
}

fn confirm(named: &NamedPage, telling: &[&str], sources: &Sources) -> Reference {
    let page = page_at(&named.url, sources.pages);
    let quote = plain(&named.quote);
    let names_what_happens = telling.iter().any(|it| mentions(&quote, it));
    let is_confirmed = page.is_some_and(|page| plain(&page.text).contains(&quote));
    Reference {
        url: named.url.clone(),
        title: page.map_or(String::new(), |page| page.title.clone()),
        quote: named.quote.clone(),
        is_official: is_official(&named.url, sources.official_sites),
        is_confirmed: is_confirmed && names_what_happens,
    }
}

fn page_at<'a>(url: &str, pages: &'a [WebPage]) -> Option<&'a WebPage> {
    let without_fragment = |url: &str| {
        let mut url = Url::parse(url).ok()?;
        url.set_fragment(None);
        Some(url)
    };
    let wanted = without_fragment(url)?;
    let mut pages = pages.iter();
    pages.find(|page| without_fragment(&page.url).as_ref() == Some(&wanted))
}

fn is_official(url: &str, sites: &[String]) -> bool {
    let Ok(url) = Url::parse(url) else {
        return false;
    };
    let Some(host) = url.host_str().filter(|_| url.scheme() == "https") else {
        return false;
    };
    sites.iter().any(|site| {
        let (site, path) = site.split_once('/').unwrap_or((site, ""));
        let folder = format!("/{path}/");
        host == site && (path.is_empty() || url.path().starts_with(&folder))
    })
}

/// The texts of a log, apart into what the source always writes and what belongs to this one event.
#[derive(Default)]
struct Parts {
    fields: BTreeSet<String>,
    values: BTreeSet<String>,
    /// The log as it is, if it is no JSON.
    text: Option<String>,
}

impl Parts {
    fn of(log: &str) -> Self {
        let mut parts = Self::default();
        match serde_json::from_str::<Value>(log) {
            Ok(json) => parts.add(&json),
            Err(_) => {
                let words = log.split_whitespace();
                let words = words.map(|it| it.trim_matches(|c: char| !c.is_alphanumeric()));
                let with_letters = words.filter(|it| it.contains(char::is_alphabetic));
                parts.values = with_letters.map(str::to_owned).collect();
                parts.text = Some(plain(log));
            }
        }
        parts
    }

    fn add(&mut self, json: &Value) {
        match json {
            Value::Object(fields) => {
                for (name, value) in fields {
                    self.fields.insert(name.clone());
                    self.add(value);
                }
            }
            Value::Array(items) => items.iter().for_each(|item| self.add(item)),
            Value::String(text) if !text.is_empty() => {
                self.values.insert(text.clone());
            }
            _ => {}
        }
    }

    fn have(&self, telling: &str) -> bool {
        match &self.text {
            Some(text) => mentions(text, telling),
            None => self.values.contains(telling),
        }
    }
}

/// Without the signs of Markdown and with single spaces, because a page and a quote of it often differ there.
fn plain(text: &str) -> String {
    let without_signs = text.replace(['`', '\\', '*'], "");
    without_signs
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
}

/// As a whole: `StopLogging` is not mentioned by `StopLoggingNow`.
fn mentions(text: &str, wanted: &str) -> bool {
    let wanted = plain(wanted);
    let goes_on = |c: char| c.is_alphanumeric() || c == '_';
    !wanted.is_empty()
        && text.match_indices(&wanted).any(|(start, found)| {
            let before = text[..start].chars().next_back();
            let after = text[start + found.len()..].chars().next();
            !before.is_some_and(goes_on) && !after.is_some_and(goes_on)
        })
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    const PAGE: &str = "https://docs.aws.amazon.com/trail.html";
    const TEXT: &str =
        "The `StopLogging` action\n suspends the recording. \"eventName\": \"StopLogging\"";

    fn page(url: &str, text: &str) -> WebPage {
        serde_json::from_value(json!({ "url": url, "title": "Trails", "text": text })).unwrap()
    }

    fn found(log: &str, telling: &[&str], url: &str, quote: &str) -> FoundLog {
        serde_json::from_value(json!({
            "log": log, "telling_values": telling, "doubts": "",
            "references": [{ "url": url, "quote": quote }],
        }))
        .unwrap()
    }

    fn checked(found: &FoundLog, pages: &[WebPage]) -> Evidence {
        let sources = Sources {
            pages,
            ours: ".Records = body.Records; .time = record.eventTime",
            official_sites: &[
                "docs.aws.amazon.com".to_owned(),
                "github.com/openssh".to_owned(),
            ],
        };
        check(found, &sources)
    }

    const LOG: &str =
        r#"{"Records":[{"eventName":"StopLogging","eventTime":"2026-01-15T10:00:00Z"}]}"#;
    const QUOTE: &str = "The StopLogging action suspends the recording.";

    #[test]
    fn an_official_page_with_the_quote_makes_a_log_documented() {
        let found = found(LOG, &["StopLogging"], &format!("{PAGE}#actions"), QUOTE);
        let evidence = checked(&found, &[page(PAGE, TEXT)]);
        assert_eq!(evidence.trust, Trust::Documented);
        assert_eq!(evidence.made_up_values, ["2026-01-15T10:00:00Z"]);
        assert_eq!(evidence.references[0].title, "Trails");
    }

    /// Each of these is a way in which a model can be wrong while it says that it is sure.
    #[test]
    fn what_the_pages_do_not_say_is_a_guess() {
        let opened = [page(PAGE, TEXT)];
        for (what, found) in [
            (
                "nobody opened the page",
                found(
                    LOG,
                    &["StopLogging"],
                    "https://docs.aws.amazon.com/other",
                    QUOTE,
                ),
            ),
            (
                "the quote is made up",
                found(LOG, &["StopLogging"], PAGE, "StopLogging turns it off"),
            ),
            (
                "the quote is about nothing",
                found(LOG, &["StopLogging"], PAGE, "suspends the recording"),
            ),
            (
                "it is not in the log",
                found(LOG, &["DeleteTrail"], PAGE, QUOTE),
            ),
            ("nothing says what happens", found(LOG, &[], PAGE, QUOTE)),
            (
                "only a part is there",
                found(
                    &LOG.replace("StopLogging", "StopLog"),
                    &["StopLog"],
                    PAGE,
                    "StopLog",
                ),
            ),
            (
                "one of two is not there",
                found(
                    &LOG.replace("}]", r#","errorCode":"Nope"}]"#),
                    &["StopLogging", "Nope"],
                    PAGE,
                    QUOTE,
                ),
            ),
            (
                "it is no address",
                found(LOG, &["StopLogging"], "the manual", QUOTE),
            ),
        ] {
            assert_eq!(checked(&found, &opened).trust, Trust::Guess, "{what}");
        }
        let found = found(LOG, &["StopLogging"], PAGE, QUOTE);
        assert_eq!(checked(&found, &[]).trust, Trust::Guess);
        assert_eq!(
            checked(&found, &[page(PAGE, "")]).trust,
            Trust::Guess,
            "a PDF"
        );
    }

    #[test]
    fn a_blog_or_an_unknown_field_makes_it_less_sure() {
        for blog in [
            "https://blog.example.com/a",
            "http://docs.aws.amazon.com/trail.html",
            "https://docs.aws.amazon.com.example.com/a",
            "https://docs.aws.amazon.com@example.com/a",
            "https://github.com/openssh-fans/a",
        ] {
            let found = found(LOG, &["StopLogging"], blog, QUOTE);
            let evidence = checked(&found, &[page(blog, TEXT)]);
            assert_eq!(evidence.trust, Trust::Partly, "{blog}");
        }
        let log = LOG.replace("eventTime", "eventMoment");
        let found = found(&log, &["StopLogging"], PAGE, QUOTE);
        let evidence = checked(&found, &[page(PAGE, TEXT)]);
        assert_eq!(evidence.trust, Trust::Partly);
        assert_eq!(evidence.unknown_fields, ["eventMoment"]);
    }

    #[test]
    fn a_log_can_be_a_line_of_text() {
        let log = "<86>1 2026-01-15T10:00:00Z web-1 sshd 7 - - Failed password for root from 203.0.113.9 port 50022 ssh2";
        let url = "https://github.com/openssh/openssh-portable/wiki";
        let text = "sshd writes Failed password for root from 192.0.2.1 port 22 ssh2";
        let found = found(log, &["Failed password for"], url, text);
        let evidence = checked(&found, &[page(url, text)]);
        assert_eq!(evidence.trust, Trust::Documented);
        assert_eq!(evidence.made_up_values, ["2026-01-15T10:00:00Z", "web-1"]);
    }
}
