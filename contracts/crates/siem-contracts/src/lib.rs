//! Shared contracts: record types, portable interfaces, and identity rules.
//!
//! The record types are generated from `contracts/schemas`. Enable the `testing` feature for
//! in-memory fakes of every interface.

pub mod checked;

mod generated;
pub mod identity;
mod interface_error;
pub mod interfaces;
#[cfg(feature = "testing")]
pub mod testing;
mod time;

pub use generated::*;
pub use interface_error::{InterfaceError, Result};
