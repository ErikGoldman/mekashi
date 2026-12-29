//! Messages between a Rust service and the Rattle programs of the verified core.
//!
//! `contracts/DECISION_MESSAGES.md` describes the bytes for readers who do not use Rust.
//! `contracts/suite/decisions.json` holds known answers for every program.

mod messages;
mod stages;
mod wire;

use std::fmt::Debug;

use async_trait::async_trait;
use borsh::{BorshDeserialize, BorshSerialize};

pub use messages::*;
pub use stages::*;
pub use wire::{
    LENGTH_PREFIX_BYTES, MAX_MESSAGE_BYTES, PROTOCOL_VERSION, Reply, ReplyBody, Request,
    StageMessage, StageMessageBody, WireError, decode_message, encode_message,
};

/// One module of the verified core. Each is a program of its own.
pub trait Decision: Send + Sync + 'static {
    /// File name of the program, and its name in `suite/decisions.json`.
    const PROGRAM: &str;
    type Question: BorshSerialize + BorshDeserialize + Clone + Debug + PartialEq + Send + Sync;
    type Answer: BorshSerialize + BorshDeserialize + Clone + Debug + PartialEq + Send + Sync;
}

/// A running program. Workstream D's client implements it.
#[async_trait]
pub trait DecisionProgram<D: Decision>: Send + Sync {
    /// Each [`Decision`] states what the caller does when this fails.
    async fn ask(&self, question: &D::Question) -> Result<D::Answer, ProgramFailure>;
}

/// The program gave no usable answer. The client has already stopped it, because a late reply
/// could be taken for the answer to the next question.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum ProgramFailure {
    #[error("the program is not running")]
    Stopped,
    #[error("the program did not answer in time")]
    TimedOut,
    #[error("the reply is damaged or answers another question")]
    BadReply,
    #[error("the program could not read the question")]
    QuestionRefused,
    #[error("the question is too large")]
    QuestionTooLarge,
}

#[async_trait]
impl<D: Decision, P: DecisionProgram<D> + ?Sized> DecisionProgram<D> for std::sync::Arc<P> {
    async fn ask(&self, question: &D::Question) -> Result<D::Answer, ProgramFailure> {
        (**self).ask(question).await
    }
}
