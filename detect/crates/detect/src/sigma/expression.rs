use std::collections::{BTreeMap, VecDeque};

use super::{NotImported, Result, all_of, any_of};
use crate::condition::Condition;
use crate::pattern::Pattern;

/// Deep enough for any real rule, and not so deep that reading it could exhaust the stack.
const MAX_DEPTH: usize = 50;

/// How a Sigma rule joins its searches, such as `selection and not 1 of filter_*`.
#[derive(Debug, PartialEq)]
pub(super) enum Expression {
    And(Vec<Expression>),
    Or(Vec<Expression>),
    Not(Box<Expression>),
    Search(String),
    AllOf(Names),
    OneOf(Names),
}

#[derive(Debug, PartialEq)]
pub(super) enum Names {
    /// Of all searches, except those whose name begins with an underscore.
    Them,
    Like(Pattern),
}

impl Expression {
    pub fn read(text: &str) -> Result<Self> {
        let spaced = text.replace('(', " ( ").replace(')', " ) ");
        let mut words = Words(spaced.split_whitespace().collect());
        let expression = words.either(0)?;
        match words.0.front() {
            None => Ok(expression),
            Some(word) => Err(problem(&format!("nothing can follow before `{word}`"))),
        }
    }

    pub fn with(&self, searches: &BTreeMap<&str, Condition>) -> Result<Condition> {
        let each = |parts: &[Self]| -> Result<Vec<Condition>> {
            parts.iter().map(|part| part.with(searches)).collect()
        };
        match self {
            Self::And(parts) => all_of(each(parts)?),
            Self::Or(parts) => any_of(each(parts)?),
            Self::Not(part) => Ok(Condition::Not(Box::new(part.with(searches)?))),
            Self::Search(name) => {
                let search = searches.get(name.as_str()).cloned();
                search.ok_or_else(|| problem(&format!("there is no search `{name}`")))
            }
            Self::AllOf(names) => all_of(names.of(searches)?),
            Self::OneOf(names) => any_of(names.of(searches)?),
        }
    }
}

impl Names {
    fn of(&self, searches: &BTreeMap<&str, Condition>) -> Result<Vec<Condition>> {
        let is_meant = |name: &str| match self {
            Self::Them => !name.starts_with('_'),
            Self::Like(pattern) => pattern.matches(name),
        };
        let meant = searches.iter().filter(|(name, _)| is_meant(name));
        let meant: Vec<_> = meant.map(|(_, search)| search.clone()).collect();
        if meant.is_empty() {
            return Err(problem("no search has a name that it asks for"));
        }
        Ok(meant)
    }
}

/// The words that nobody has read yet. `not` binds more closely than `and`, and `and` more closely than `or`.
struct Words<'a>(VecDeque<&'a str>);

impl<'a> Words<'a> {
    fn either(&mut self, depth: usize) -> Result<Expression> {
        let mut parts = vec![self.both(depth)?];
        while self.follows("or") {
            parts.push(self.both(depth)?);
        }
        Ok(one_or(Expression::Or, parts))
    }

    fn both(&mut self, depth: usize) -> Result<Expression> {
        let mut parts = vec![self.single(depth)?];
        while self.follows("and") {
            parts.push(self.single(depth)?);
        }
        Ok(one_or(Expression::And, parts))
    }

    fn single(&mut self, depth: usize) -> Result<Expression> {
        if depth > MAX_DEPTH {
            return Err(problem("it is nested too deeply"));
        }
        if self.follows("not") {
            return Ok(Expression::Not(Box::new(self.single(depth + 1)?)));
        }
        if self.follows("(") {
            let inside = self.either(depth + 1)?;
            return match self.follows(")") {
                true => Ok(inside),
                false => Err(problem("a bracket is not closed")),
            };
        }
        let word = self.next()?;
        if !self.follows("of") {
            return match is_name(word) {
                true => Ok(Expression::Search(word.to_owned())),
                false => Err(problem(&format!("`{word}` is not the name of a search"))),
            };
        }
        let names = match self.next()? {
            "them" => Names::Them,
            pattern => Names::Like(Pattern::from(pattern.to_owned())),
        };
        match word {
            "all" => Ok(Expression::AllOf(names)),
            "1" | "any" => Ok(Expression::OneOf(names)),
            other => Err(problem(&format!("`{other} of` is not supported"))),
        }
    }

    fn next(&mut self) -> Result<&'a str> {
        let word = self.0.pop_front();
        word.ok_or_else(|| problem("it ends too early"))
    }

    fn follows(&mut self, word: &str) -> bool {
        let follows = self
            .0
            .front()
            .is_some_and(|next| next.eq_ignore_ascii_case(word));
        if follows {
            self.0.pop_front();
        }
        follows
    }
}

/// This also refuses `|`, which would count or sum up events.
fn is_name(word: &str) -> bool {
    let reserved = ["and", "or", "of", "them"];
    word.chars()
        .all(|character| character.is_alphanumeric() || "_-.".contains(character))
        && !reserved.contains(&word)
}

fn one_or(join: fn(Vec<Expression>) -> Expression, mut parts: Vec<Expression>) -> Expression {
    match parts.len() {
        1 => parts.remove(0),
        _ => join(parts),
    }
}

fn problem(what: &str) -> NotImported {
    NotImported::Condition(what.to_owned())
}
