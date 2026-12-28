use siem_contracts::identity::sha256;
use siem_contracts::{Id, Sha256};

/// Gives failures of one parser with the same cause the same fingerprint.
///
/// Numbers in an error usually come from the log, such as "line 1 column 57", so they are ignored.
/// The exception is the place in the program, as in "at (120:135)", which tells causes apart.
pub fn fingerprint(parser_id: &Id, error: &str) -> Sha256 {
    let cause: Vec<String> = error.split_inclusive(')').map(without_numbers).collect();
    sha256(
        ["parse failure", parser_id, &cause.concat()]
            .join("\n")
            .as_bytes(),
    )
}

fn without_numbers(text: &str) -> String {
    let (before, place) = text
        .rfind("at (")
        .map_or((text, ""), |start| text.split_at(start));
    let mut cause = String::new();
    for character in before.chars() {
        match character.is_ascii_digit() {
            true if cause.ends_with('#') => {}
            true => cause.push('#'),
            false => cause.push(character),
        }
    }
    cause + place
}

#[cfg(test)]
mod tests {
    use super::*;

    fn of(error: &str) -> Sha256 {
        fingerprint(&Id::try_from("p").unwrap(), error)
    }

    #[test]
    fn numbers_from_the_log_do_not_matter_and_the_place_does() {
        let error = |place, column| {
            of(&format!(
                "function call error for \"parse_json\" at ({place}): bad JSON (column {column})"
            ))
        };
        assert_eq!(error("10:20", 5), error("10:20", 1234));
        assert_ne!(error("10:20", 5), error("30:40", 5));
        assert_ne!(of("one cause"), of("another cause"));
    }
}
