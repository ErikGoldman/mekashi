//! Who may come in from a provider, and what they may do here.

use serde::{Deserialize, Serialize};
use siem_contracts::NonEmptyText;

/// What somebody may do. The later one may do everything that the earlier one may.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Role {
    /// Looks at everything, searches, and gives verdicts.
    Analyst,
    /// Also changes settings, rules, parsers and accounts.
    Admin,
}

/// Gives everybody who fits a role.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Grant {
    pub to: Whom,
    pub role: Role,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Whom {
    Address(NonEmptyText),
    /// Everybody with an address there, but not in a domain below it.
    Domain(NonEmptyText),
    /// Exactly as the provider names it. Microsoft sends an ID in place of a name.
    Group(NonEmptyText),
}

/// None if nothing lets the person in. Otherwise the highest role that anything gives them.
pub(crate) fn role_of(grants: &[Grant], address: &str, groups: &[String]) -> Option<Role> {
    let fitting = grants.iter().filter(|grant| match &grant.to {
        Whom::Address(allowed) => allowed.eq_ignore_ascii_case(address),
        Whom::Domain(allowed) => address
            .rsplit_once('@')
            .is_some_and(|(_, domain)| allowed.eq_ignore_ascii_case(domain)),
        Whom::Group(allowed) => groups.iter().any(|group| **group == ***allowed),
    });
    fitting.map(|grant| grant.role).max()
}

impl Whom {
    /// Nobody has an address or a domain with spaces, so it must be a mistake.
    pub(crate) fn is_readable(&self) -> bool {
        match self {
            Self::Address(text) => text.contains('@') && !text.contains(char::is_whitespace),
            Self::Domain(text) => !text.contains('@') && !text.contains(char::is_whitespace),
            Self::Group(_) => true,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_highest_role_counts() {
        let grant = |to, role| Grant { to, role };
        let text = |text: &str| text.parse::<NonEmptyText>().unwrap();
        let grants = [
            grant(Whom::Group(text("SIEM admins")), Role::Admin),
            grant(Whom::Domain(text("example.com")), Role::Analyst),
            grant(
                Whom::Address(text("guest@elsewhere.example")),
                Role::Analyst,
            ),
        ];
        let role = |address: &str, groups: &[&str]| {
            let groups: Vec<_> = groups.iter().map(|&it| it.to_owned()).collect();
            role_of(&grants, address, &groups)
        };
        assert_eq!(role("kim@Example.com", &[]), Some(Role::Analyst));
        assert_eq!(role("kim@example.com", &["SIEM admins"]), Some(Role::Admin));
        assert_eq!(role("x@y.example", &["SIEM admins"]), Some(Role::Admin));
        assert_eq!(role("GUEST@elsewhere.example", &[]), Some(Role::Analyst));
        for (address, groups) in [
            ("kim@sub.example.com", vec![]),
            ("kim@example.com@evil.example", vec![]),
            ("kim@elsewhere.example", vec!["siem admins", "SIEM"]),
            ("example.com", vec![]),
        ] {
            assert_eq!(role(address, &groups), None, "{address}");
        }
    }
}
