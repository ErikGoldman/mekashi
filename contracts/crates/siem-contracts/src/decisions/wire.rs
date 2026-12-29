use borsh::{BorshDeserialize, BorshSerialize};

#[path = "../../../../../core/messages/src/limits.rt"]
mod limits;

pub use limits::PROTOCOL_VERSION;

/// Largest message without its length prefix.
pub const MAX_MESSAGE_BYTES: usize = limits::MAX_MESSAGE_BYTES as usize;

pub const LENGTH_PREFIX_BYTES: usize = 4;

#[derive(Clone, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub struct Request<Question> {
    pub protocol_version: u16,
    pub request_id: u64,
    pub question: Question,
}

#[derive(Clone, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub struct Reply<Answer> {
    /// Copied from the request, or 0 when the program could not read one.
    pub request_id: u64,
    pub body: ReplyBody<Answer>,
}

#[derive(Clone, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub enum ReplyBody<Answer> {
    Answer(Answer),
    /// The request is damaged or has another protocol version.
    Refused,
}

/// What the program of a stage sends. A call waits for its reply, which has no request ID.
#[derive(Clone, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub struct StageMessage<Call, Outcome> {
    pub request_id: u64,
    pub body: StageMessageBody<Call, Outcome>,
}

/// The first two are as in [`ReplyBody`].
#[derive(Clone, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub enum StageMessageBody<Call, Outcome> {
    Outcome(Outcome),
    Refused,
    Call(Call),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum WireError {
    #[error("the message is larger than {MAX_MESSAGE_BYTES} bytes")]
    TooLarge,
    #[error("the message is damaged")]
    Damaged,
}

/// Returns the message with its length prefix.
pub fn encode_message<T: BorshSerialize>(message: &T) -> Result<Vec<u8>, WireError> {
    let mut bytes = vec![0; LENGTH_PREFIX_BYTES];
    message
        .serialize(&mut bytes)
        .map_err(|_| WireError::TooLarge)?;
    let length = bytes.len() - LENGTH_PREFIX_BYTES;
    if length > MAX_MESSAGE_BYTES {
        return Err(WireError::TooLarge);
    }
    let prefix = u32::try_from(length).map_err(|_| WireError::TooLarge)?;
    bytes[..LENGTH_PREFIX_BYTES].copy_from_slice(&prefix.to_le_bytes());
    Ok(bytes)
}

/// Reads one message without its length prefix. Refuses bytes left over at the end.
pub fn decode_message<T: BorshDeserialize>(bytes: &[u8]) -> Result<T, WireError> {
    borsh::from_slice(bytes).map_err(|_| WireError::Damaged)
}
