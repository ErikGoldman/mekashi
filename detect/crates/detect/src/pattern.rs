use std::fmt;

use serde::{Deserialize, Serialize};

/// A text in which `*` stands for any text and `?` for any character. Upper and lower case are the same. A backslash before
/// `*`, `?` or another backslash takes away its meaning, and stands for itself elsewhere. Sigma has the same rules.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(from = "String", into = "String")]
pub struct Pattern(Vec<Part>);

#[derive(Clone, Copy, Debug, PartialEq)]
enum Part {
    AnyText,
    AnyCharacter,
    Character(char),
}

impl Pattern {
    pub fn anywhere(self) -> Self {
        self.at_the_end().at_the_start()
    }

    pub fn at_the_start(mut self) -> Self {
        self.0.push(Part::AnyText);
        self
    }

    pub fn at_the_end(mut self) -> Self {
        self.0.insert(0, Part::AnyText);
        self
    }

    /// Takes at most about the product of both lengths, because only the last `*` is ever tried again.
    pub fn matches(&self, text: &str) -> bool {
        let text: Vec<char> = text.chars().flat_map(char::to_lowercase).collect();
        let (mut part, mut place) = (0, 0);
        let mut last_any_text = None;
        while place < text.len() {
            match self.0.get(part) {
                Some(Part::AnyText) => {
                    part += 1;
                    last_any_text = Some((part, place));
                }
                Some(one) if one.is(text[place]) => {
                    part += 1;
                    place += 1;
                }
                _ => {
                    let Some((after, end)) = &mut last_any_text else {
                        return false;
                    };
                    *end += 1;
                    (part, place) = (*after, *end);
                }
            }
        }
        self.0[part..].iter().all(|part| *part == Part::AnyText)
    }
}

impl Part {
    fn is(self, character: char) -> bool {
        match self {
            Self::AnyText => false,
            Self::AnyCharacter => true,
            Self::Character(expected) => expected == character,
        }
    }
}

impl From<String> for Pattern {
    fn from(text: String) -> Self {
        let mut characters = text.chars().peekable();
        let mut parts = Vec::new();
        while let Some(character) = characters.next() {
            let escaped = match character {
                '\\' => characters.next_if(|next| matches!(next, '*' | '?' | '\\')),
                _ => None,
            };
            match (character, escaped) {
                ('*', _) => parts.push(Part::AnyText),
                ('?', _) => parts.push(Part::AnyCharacter),
                (character, escaped) => {
                    let lower = escaped.unwrap_or(character).to_lowercase();
                    parts.extend(lower.map(Part::Character));
                }
            }
        }
        Self(parts)
    }
}

impl fmt::Display for Pattern {
    fn fmt(&self, formatter: &mut fmt::Formatter) -> fmt::Result {
        for part in &self.0 {
            match part {
                Part::AnyText => write!(formatter, "*")?,
                Part::AnyCharacter => write!(formatter, "?")?,
                Part::Character(special @ ('*' | '?' | '\\')) => write!(formatter, "\\{special}")?,
                Part::Character(character) => write!(formatter, "{character}")?,
            }
        }
        Ok(())
    }
}

impl From<Pattern> for String {
    fn from(pattern: Pattern) -> Self {
        pattern.to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::{Part, Pattern};

    fn pattern(text: &str) -> Pattern {
        Pattern::from(text.to_owned())
    }

    #[test]
    fn wildcards_stand_for_any_text() {
        for (like, text, matches) in [
            ("root", "Root", true),
            ("root", "roots", false),
            ("Delete*", "deleteTrail", true),
            ("*trail", "DeleteTrail", true),
            ("d?lete*", "Delete", true),
            ("d?lete", "Dlete", false),
            ("*a*b*c", "xxaxbxbxc", true),
            ("*a*b*c", "xxaxbxbx", false),
            ("", "", true),
            ("", "a", false),
            ("*", "", true),
            ("Ä*", "äb", true),
        ] {
            assert_eq!(pattern(like).matches(text), matches, "{like} {text}");
        }
    }

    /// What the wildcards mean, without a thought about time.
    fn is_like(parts: &[Part], text: &[char]) -> bool {
        let Some((part, rest)) = parts.split_first() else {
            return text.is_empty();
        };
        match part {
            Part::AnyText => (0..=text.len()).any(|start| is_like(rest, &text[start..])),
            one => text
                .split_first()
                .is_some_and(|(next, later)| one.is(*next) && is_like(rest, later)),
        }
    }

    fn texts(alphabet: &[char], longest: usize) -> Vec<String> {
        let mut all = vec![String::new()];
        let mut last = 0;
        for _ in 0..longest {
            let next = all.len();
            for shorter in last..next {
                for character in alphabet {
                    all.push(format!("{}{character}", all[shorter]));
                }
            }
            last = next;
        }
        all
    }

    #[test]
    fn every_short_pattern_matches_what_the_wildcards_mean() {
        let short = texts(&['a', 'b'], 6);
        for like in texts(&['a', 'b', '*', '?'], 5) {
            let pattern = pattern(&like);
            for text in &short {
                let characters: Vec<char> = text.chars().collect();
                let expected = is_like(&pattern.0, &characters);
                assert_eq!(pattern.matches(text), expected, "{like} {text}");
            }
        }
    }

    #[test]
    fn a_backslash_takes_away_the_meaning_of_a_wildcard() {
        assert!(pattern(r"a\*b").matches("a*b"));
        assert!(!pattern(r"a\*b").matches("axb"));
        assert!(pattern(r"c:\windows").matches(r"C:\Windows"));
        assert!(pattern(r"c:\\*").matches(r"C:\Windows"));
        // Otherwise the last backslash would take away the meaning of the `*` that is added.
        assert!(pattern(r"temp\").anywhere().matches(r"C:\Temp\x"));
    }

    #[test]
    fn a_pattern_stays_the_same_when_it_is_stored() {
        for text in [r"a\*b", r"c:\\*", r"x\y", "*?*", r"\\\*"] {
            let first = pattern(text);
            assert_eq!(pattern(&first.to_string()), first, "{text}");
        }
        let ends_in_backslash = pattern(r"temp\").anywhere();
        assert_eq!(pattern(&ends_in_backslash.to_string()), ends_in_backslash);
    }

    #[test]
    fn a_long_pattern_does_not_take_long() {
        let text = "a".repeat(20_000);
        assert!(
            !pattern(&"*a".repeat(200))
                .anywhere()
                .matches(&"b".repeat(20_000))
        );
        assert!(!pattern(&format!("{}b", "*a".repeat(200))).matches(&text));
    }
}
