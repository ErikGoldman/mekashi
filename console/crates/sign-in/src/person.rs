use axum::extract::FromRequestParts;
use axum::http::request::Parts;
use siem_contracts::interfaces::{Clock, Kv};
use siem_contracts::{NonEmptyText, SettingEditor, TraceId};
use uuid::Uuid;

use crate::access::{Role, role_of};
use crate::error::SignInError;
use crate::oidc_settings::OidcSetting;
use crate::providers::Said;

/// Who is signed in. A handler that takes one works only behind [`protect`](crate::protect).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Person {
    name: NonEmptyText,
    role: Role,
    came_from: Option<CameFrom>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct CameFrom {
    pub provider_id: String,
    pub said: Said,
    pub directory_groups: Vec<String>,
}

impl Person {
    pub(crate) fn new(name: NonEmptyText, role: Role, came_from: Option<CameFrom>) -> Self {
        Self {
            name,
            role,
            came_from,
        }
    }

    /// Whether this person would be no admin any more with this setting.
    pub(crate) fn is_demoted_by(&self, setting: &OidcSetting) -> bool {
        let Some(from) = &self.came_from else {
            return false;
        };
        if from.provider_id != setting.provider_id.as_str() {
            return false;
        }
        let mut groups = match setting.groups_claim {
            Some(_) => from.said.groups.clone(),
            None => vec![],
        };
        if setting.scim.is_some() {
            groups.extend(from.directory_groups.clone());
        }
        let role = role_of(&setting.access, &from.said.address, &groups);
        !setting.is_enabled || role != Some(Role::Admin)
    }

    pub fn role(&self) -> Role {
        self.role
    }

    pub fn name(&self) -> &NonEmptyText {
        &self.name
    }

    /// Changes settings in the name of this person.
    pub fn editor<'a>(&self, kv: &'a dyn Kv, clock: &'a dyn Clock) -> SettingEditor<'a> {
        editor(self.name.clone(), kv, clock)
    }
}

/// For a change that nobody who is signed in makes.
pub(crate) fn editor<'a>(
    user: NonEmptyText,
    kv: &'a dyn Kv,
    clock: &'a dyn Clock,
) -> SettingEditor<'a> {
    SettingEditor {
        kv,
        clock,
        user,
        trace_id: TraceId::try_from(Uuid::new_v4().simple().to_string()).expect("hex digits"),
    }
}

impl<S: Send + Sync> FromRequestParts<S> for Person {
    type Rejection = SignInError;

    async fn from_request_parts(parts: &mut Parts, _: &S) -> Result<Self, SignInError> {
        let person = parts.extensions.get::<Self>();
        person.cloned().ok_or(SignInError::NoSession)
    }
}
