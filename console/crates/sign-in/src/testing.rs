//! For tests of a page behind the sign-in.

use axum::http::header;
use axum::http::request::Builder;

use crate::access::Role;
use crate::accounts::AccountName;
use crate::browsers::Browser;
use crate::person::editor;
use crate::sign_in::{Acceptance, SignIn, SignInServices};

/// The browser of somebody who is signed in.
#[derive(Clone)]
pub struct SignedIn {
    cookie: String,
    origin: String,
}

impl SignedIn {
    /// Makes the first account, in the same way as a person.
    pub async fn as_first_person(sign_in: &SignIn, name: &str) -> Self {
        let link = sign_in.first_account_link().await;
        let link = link.expect("it can look").expect("there is no account yet");
        Self::with_link(sign_in, &link, Some(name.to_owned())).await
    }

    /// Somebody whom an admin has let in.
    pub async fn as_analyst(sign_in: &SignIn, admin: &str, name: &str) -> Self {
        let SignInServices { kv, clock, .. } = &sign_in.services;
        let editor = editor(admin.parse().expect("it is a name"), &**kv, &**clock);
        let name = AccountName::try_from(name.to_owned()).expect("it is a name");
        let link = sign_in.add_account(&editor, &name, Role::Analyst).await;
        Self::with_link(sign_in, &link.expect("the name is free"), None).await
    }

    async fn with_link(sign_in: &SignIn, link: &str, name: Option<String>) -> Self {
        let (_, code) = link.split_once('=').expect("the link has a code");
        let acceptance = Acceptance {
            code: code.to_owned(),
            name,
            password: "a long test password".to_owned(),
        };
        let secret = sign_in.accept(acceptance, &Browser::new()).await;
        let secret = secret.expect("the code is good");
        let cookie = sign_in.session_cookie_name();
        Self {
            cookie: format!("{cookie}={secret}"),
            origin: sign_in.page.origin(),
        }
    }

    pub fn ask(&self, request: Builder) -> Builder {
        request
            .header(header::COOKIE, &self.cookie)
            .header(header::ORIGIN, &self.origin)
    }
}
