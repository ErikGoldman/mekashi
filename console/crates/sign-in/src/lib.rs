//! Lets people in, and tells the rest of the console who they are.
//!
//! [`protect`] puts a router behind the sign-in. People have an account of this system, or come from an identity
//! provider. Only this crate knows from which. The proved programs V38 and V39 decide whether a session is still good and
//! whether a code works.

mod access;
mod accounts;
mod audit;
mod browsers;
mod directory;
mod error;
mod http;
mod oidc;
mod oidc_settings;
mod one_time_codes;
mod own_accounts;
mod page_address;
mod passwords;
mod person;
mod providers;
mod scim;
mod secret;
mod sessions;
mod sign_in;
#[cfg(feature = "testing")]
pub mod testing;
mod times;

pub use access::{Grant, Role, Whom};
pub use accounts::{Account, AccountName, Identity, InvalidName};
pub use error::{Refusal, SignInError};
pub use http::{Pages, protect};
pub use oidc_settings::{OidcSetting, ScimSetting, save_sign_in_provider};
pub use page_address::PageAddress;
pub use person::Person;
pub use sign_in::{SignIn, SignInServices};
