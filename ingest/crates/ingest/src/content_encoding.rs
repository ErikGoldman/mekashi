use std::io::Read;

use flate2::read::MultiGzDecoder;

use crate::endpoint::{MAX_BODY_BYTES, Rejection};
use crate::upload_memory::Reserved;

const STEP_BYTES: usize = 64 * 1024;

/// Undoes the encoding named in a `Content-Encoding` header.
pub(crate) fn decode(
    encoding: Option<&str>,
    body: Vec<u8>,
    memory: &mut Reserved,
) -> Result<Vec<u8>, Rejection> {
    match encoding.map(str::to_ascii_lowercase).as_deref() {
        None | Some("identity") => Ok(body),
        Some("gzip" | "x-gzip") => gunzip(&body, memory),
        Some(_) => Err(Rejection::UnsupportedEncoding),
    }
}

/// Stops at the size limit, because a small body can expand to more than the memory holds.
fn gunzip(compressed: &[u8], memory: &mut Reserved) -> Result<Vec<u8>, Rejection> {
    let mut decoder = MultiGzDecoder::new(compressed);
    let mut body = Vec::new();
    loop {
        memory.grow(STEP_BYTES)?;
        let mut step = decoder.by_ref().take(STEP_BYTES as u64);
        let read = step.read_to_end(&mut body);
        let read = read.map_err(|_| Rejection::DamagedEncoding)?;
        if body.len() > MAX_BODY_BYTES {
            return Err(Rejection::BodyTooLarge);
        }
        if read < STEP_BYTES {
            return Ok(body);
        }
    }
}
