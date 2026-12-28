use std::io::Read;

use flate2::read::MultiGzDecoder;

use crate::endpoint::{MAX_BODY_BYTES, Rejection};

/// Undoes the encoding named in a `Content-Encoding` header.
pub fn decode(encoding: Option<&str>, body: Vec<u8>) -> Result<Vec<u8>, Rejection> {
    match encoding.map(str::to_ascii_lowercase).as_deref() {
        None | Some("identity") => Ok(body),
        Some("gzip" | "x-gzip") => gunzip(&body),
        Some(_) => Err(Rejection::UnsupportedEncoding),
    }
}

/// Stops at the size limit, because a small body can expand to more than the memory holds.
fn gunzip(compressed: &[u8]) -> Result<Vec<u8>, Rejection> {
    let mut body = Vec::new();
    MultiGzDecoder::new(compressed)
        .take(MAX_BODY_BYTES as u64 + 1)
        .read_to_end(&mut body)
        .map_err(|_| Rejection::DamagedEncoding)?;
    if body.len() > MAX_BODY_BYTES {
        return Err(Rejection::BodyTooLarge);
    }
    Ok(body)
}
