use std::collections::HashMap;

use aws_sdk_sqs::types::{Message, MessageAttributeValue};
use base64::Engine;
use base64::prelude::BASE64_STANDARD;

/// The attribute of a message whose body is not plain text.
pub const ENCODING: &str = "encoding";
const BASE64: &str = "base64";
/// More than the name, the type and the value of the attribute need. SQS counts them too.
const ATTRIBUTE_BYTES: usize = 100;

/// A message as SQS holds it. SQS refuses some characters, and a log can contain them.
pub struct WireBody {
    pub text: String,
    is_base64: bool,
}

impl WireBody {
    pub fn encode(body: &str) -> Self {
        let is_base64 = !body.chars().all(is_allowed);
        let text = match is_base64 {
            true => BASE64_STANDARD.encode(body),
            false => body.to_owned(),
        };
        Self { text, is_base64 }
    }

    pub fn from_message(message: &Message) -> Option<Self> {
        let encoding = message
            .message_attributes()
            .and_then(|all| all.get(ENCODING));
        Some(Self {
            text: message.body()?.to_owned(),
            is_base64: encoding.and_then(|encoding| encoding.string_value()) == Some(BASE64),
        })
    }

    /// Returns a body that we did not encode as it is. The handler then says that it is damaged.
    pub fn decode(&self) -> String {
        let decoded = self
            .is_base64
            .then(|| BASE64_STANDARD.decode(&self.text).ok())
            .flatten()
            .and_then(|bytes| String::from_utf8(bytes).ok());
        decoded.unwrap_or_else(|| self.text.clone())
    }

    pub fn attributes(&self) -> Option<HashMap<String, MessageAttributeValue>> {
        let encoding = MessageAttributeValue::builder()
            .data_type("String")
            .string_value(BASE64)
            .build()
            .expect("has a type");
        self.is_base64
            .then(|| HashMap::from([(ENCODING.to_owned(), encoding)]))
    }

    pub fn size(&self) -> usize {
        self.text.len() + ATTRIBUTE_BYTES
    }
}

/// The list in the documentation of `SendMessage`.
fn is_allowed(character: char) -> bool {
    matches!(character, '\t' | '\n' | '\r' | '\u{20}'..='\u{FFFD}' | '\u{10000}'..)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sqs_never_sees_a_character_that_it_refuses() {
        for refused in ['\0', '\u{b}', '\u{1f}', '\u{fffe}', '\u{ffff}'] {
            let body = format!("a{refused}b");
            let wire = WireBody::encode(&body);
            assert!(wire.text.chars().all(is_allowed));
            assert!(wire.attributes().is_some());
            assert_eq!(wire.decode(), body);
        }
    }

    #[test]
    fn other_text_stays_readable() {
        let body = "{\"user\": \"J\u{fc}rgen \u{1f980}\"}\r\n\t";
        let wire = WireBody::encode(body);
        assert_eq!(wire.text, body);
        assert!(wire.attributes().is_none());
        assert_eq!(wire.decode(), body);
    }
}
