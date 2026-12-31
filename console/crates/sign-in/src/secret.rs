use base64::Engine;
use base64::prelude::BASE64_URL_SAFE_NO_PAD;
use ring::aead::{AES_256_GCM, Aad, LessSafeKey, NONCE_LEN, Nonce, UnboundKey};
use ring::hmac;
use siem_contracts::identity::sha256;

/// Nobody can guess it, so a fast hash is enough to store it safely.
pub(crate) fn new_secret() -> String {
    let mut bytes = [0; 32];
    getrandom::fill(&mut bytes).expect("the system has random numbers");
    BASE64_URL_SAFE_NO_PAD.encode(bytes)
}

/// What the database gets. Whoever reads the database cannot use it.
pub(crate) fn hash(secret: &str) -> String {
    sha256(secret.as_bytes()).to_string()
}

/// Hides `text` from everybody who does not have `secret`, which must come from [`new_secret`].
pub(crate) fn seal(secret: &str, text: &str) -> String {
    let mut nonce = [0; NONCE_LEN];
    getrandom::fill(&mut nonce).expect("the system has random numbers");
    let mut sealed = text.as_bytes().to_vec();
    let for_nobody_else = Nonce::assume_unique_for_key(nonce);
    key(secret)
        .seal_in_place_append_tag(for_nobody_else, Aad::empty(), &mut sealed)
        .expect("the text is short");
    BASE64_URL_SAFE_NO_PAD.encode([&nonce[..], &sealed].concat())
}

/// None if it was sealed with another secret, or changed since.
pub(crate) fn open(secret: &str, sealed: &str) -> Option<String> {
    let sealed = BASE64_URL_SAFE_NO_PAD.decode(sealed).ok()?;
    let (nonce, sealed) = sealed.split_first_chunk::<NONCE_LEN>()?;
    let mut sealed = sealed.to_vec();
    let nonce = Nonce::assume_unique_for_key(*nonce);
    let text = key(secret)
        .open_in_place(nonce, Aad::empty(), &mut sealed)
        .ok()?;
    String::from_utf8(text.to_vec()).ok()
}

/// Not the same as [`hash`], because the database has that one.
fn key(secret: &str) -> LessSafeKey {
    let secret = hmac::Key::new(hmac::HMAC_SHA256, secret.as_bytes());
    let bytes = hmac::sign(&secret, b"seal");
    let key = UnboundKey::new(&AES_256_GCM, bytes.as_ref()).expect("both have 32 bytes");
    LessSafeKey::new(key)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_right_secret_opens_what_was_sealed() {
        let secret = new_secret();
        let sealed = seal(&secret, "a token");
        assert_eq!(open(&secret, &sealed).as_deref(), Some("a token"));
        assert_ne!(sealed, seal(&secret, "a token"));
        assert_eq!(open(&new_secret(), &sealed), None);
        assert_eq!(open(&hash(&secret), &sealed), None);
        assert_eq!(open(&secret, &sealed[1..]), None);
        assert_eq!(open(&secret, ""), None);
    }
}
