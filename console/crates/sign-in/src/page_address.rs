use siem_contracts::{InterfaceError, protected_address};
use url::Url;

/// Where people open the page. Browsers send the session only there, and changes must come from there.
#[derive(Clone, Debug)]
pub struct PageAddress(Url);

impl PageAddress {
    /// Refuses an address without encryption, unless it is on this machine.
    pub fn new(address: &str) -> Result<Self, InterfaceError> {
        protected_address(address)?;
        Ok(Self(address.parse().expect("it was read before")))
    }

    /// As browsers send it with a request.
    pub fn origin(&self) -> String {
        self.0.origin().ascii_serialization()
    }

    pub(crate) fn at(&self, path: &str) -> String {
        format!("{}{path}", self.origin())
    }

    pub(crate) fn is_encrypted(&self) -> bool {
        self.0.scheme() == "https"
    }
}
