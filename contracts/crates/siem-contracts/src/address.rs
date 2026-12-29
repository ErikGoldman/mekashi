use std::net::IpAddr;

use http::Uri;

use crate::{ErrorKind, InterfaceError, Result};

/// Reads an address that a person chose, and refuses one without encryption. Everybody on the way could
/// read what is sent there, and the credential. Only this machine may do without. No error names the
/// address, because it can be a secret.
pub fn protected_address(url: &str) -> Result<Uri> {
    let refuse = |reason: &str| Err(InterfaceError::new(ErrorKind::Permanent, reason));
    let Ok(address) = url.parse::<Uri>() else {
        return refuse("the address is not a URL");
    };
    match (address.scheme_str(), address.host()) {
        (Some("https"), Some(_)) => Ok(address),
        (Some("http"), Some(_)) if is_this_machine(&address) => Ok(address),
        _ => refuse("the address must start with https://"),
    }
}

pub fn is_this_machine(address: &Uri) -> bool {
    let host = address.host().unwrap_or_default();
    let number = host.trim_start_matches('[').trim_end_matches(']');
    host == "localhost" || number.parse().is_ok_and(|it: IpAddr| it.is_loopback())
}
