//! SCIM 2.0 (RFC 7643 and 7644): a provider tells us which people and groups it has, and who is gone.
//!
//! It has what Okta and Microsoft use: people, groups, changes of single fields, and a search for one exact value.

use std::collections::BTreeSet;
use std::sync::Arc;

use axum::extract::{FromRequestParts, Path, Query};
use axum::http::request::Parts;
use axum::http::{StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::{Map, Value, json};
use siem_contracts::InterfaceError;

use crate::directory::{Directory, Entry, Group, Member, new_id};
use crate::oidc_settings::{ScimSetting, sign_in_providers};
use crate::secret::hash;
use crate::sign_in::SignIn;

const MEMBER: &str = "urn:ietf:params:scim:schemas:core:2.0:User";
const GROUP: &str = "urn:ietf:params:scim:schemas:core:2.0:Group";
const LONGEST_PAGE: usize = 200;
/// A record of the database can have 400 KB, and an ID has 36 bytes.
const MOST_MEMBERS: usize = 5_000;
const MOST_EMAILS: usize = 50;
const LONGEST_TEXT_BYTES: usize = 1_000;

pub(crate) fn routes(sign_in: Arc<SignIn>) -> Router {
    Router::new()
        .route("/scim/{provider_id}/v2/ServiceProviderConfig", get(config))
        .route("/scim/{provider_id}/v2/ResourceTypes", get(resource_types))
        .route(
            "/scim/{provider_id}/v2/Users",
            get(list::<Member>).post(add::<Member>),
        )
        .route(
            "/scim/{provider_id}/v2/Users/{id}",
            get(show::<Member>)
                .put(replace::<Member>)
                .patch(patch::<Member>)
                .delete(delete::<Member>),
        )
        .route(
            "/scim/{provider_id}/v2/Groups",
            get(list::<Group>).post(add::<Group>),
        )
        .route(
            "/scim/{provider_id}/v2/Groups/{id}",
            get(show::<Group>)
                .put(replace::<Group>)
                .patch(patch::<Group>)
                .delete(delete::<Group>),
        )
        .with_state(sign_in)
}

struct Problem {
    status: StatusCode,
    /// One of the words that the standard has for a bad request.
    kind: Option<&'static str>,
    detail: String,
}

type Answer = Result<Response, Problem>;

impl Problem {
    fn new(status: StatusCode, detail: impl Into<String>) -> Self {
        Self {
            status,
            kind: None,
            detail: detail.into(),
        }
    }

    fn bad_value(detail: impl Into<String>) -> Self {
        Self {
            kind: Some("invalidValue"),
            ..Self::new(StatusCode::BAD_REQUEST, detail)
        }
    }

    fn not_found() -> Self {
        Self::new(StatusCode::NOT_FOUND, "there is no such resource")
    }
}

impl From<InterfaceError> for Problem {
    fn from(error: InterfaceError) -> Self {
        tracing::error!(%error, "a message of an identity provider was not handled");
        // The provider sends it again.
        Self::new(StatusCode::SERVICE_UNAVAILABLE, "try again later")
    }
}

impl IntoResponse for Problem {
    fn into_response(self) -> Response {
        let mut body = json!({
            "schemas": ["urn:ietf:params:scim:api:messages:2.0:Error"],
            "status": self.status.as_u16().to_string(),
            "detail": self.detail,
        });
        if let Some(kind) = self.kind {
            body["scimType"] = json!(kind);
        }
        scim(self.status, &body)
    }
}

fn scim(status: StatusCode, body: &Value) -> Response {
    let kind = [(header::CONTENT_TYPE, "application/scim+json")];
    (status, kind, body.to_string()).into_response()
}

/// The provider that asks. A handler that takes one works only with the token of that provider.
struct Caller {
    directory: Directory,
    /// Where its resources are.
    address: String,
}

impl FromRequestParts<Arc<SignIn>> for Caller {
    type Rejection = Problem;

    async fn from_request_parts(parts: &mut Parts, sign_in: &Arc<SignIn>) -> Result<Self, Problem> {
        // The same for a provider that does not exist, so that nobody can find out which do.
        let refused = || Problem::new(StatusCode::UNAUTHORIZED, "the token is wrong");
        let path = parts.uri.path().split('/').nth(2);
        let provider_id = path.ok_or_else(refused)?.to_owned();
        let token = parts.headers.get(header::AUTHORIZATION);
        let token = token.and_then(|token| token.to_str().ok());
        let (scheme, token) = token
            .and_then(|it| it.split_once(' '))
            .ok_or_else(refused)?;
        let kv = &sign_in.services.kv;
        let providers = sign_in_providers(&**kv).await?;
        let provider = providers
            .into_iter()
            .find(|it| it.provider_id.as_str() == provider_id);
        let scim = provider.and_then(|provider| provider.scim);
        let is_right = |known: &ScimSetting| {
            scheme.eq_ignore_ascii_case("bearer") && known.token_hash == hash(token)
        };
        let scim = scim.filter(is_right).ok_or_else(refused)?;
        Ok(Self {
            directory: Directory {
                kv: kv.clone(),
                clock: sign_in.services.clock.clone(),
                provider_id: provider_id.clone(),
                id: scim.directory_id,
            },
            address: sign_in.scim_address(&provider_id),
        })
    }
}

/// What people and groups do differently.
trait Resource: Entry {
    const PATH: &'static str;
    fn new() -> Self;
    /// Changes one field. A field that nobody here needs is ignored, because providers send many.
    fn set(&mut self, field: &Field, change: &Change) -> Result<(), Problem>;
    /// Whether everything is there that every resource must have, and nothing is too large.
    fn check(&self) -> Result<(), Problem>;
    /// None if nobody can search for this field.
    fn has(&self, field: &str, value: &str) -> Option<bool>;
    /// No two may have the same.
    fn is_same(&self, other: &Self) -> bool;
    fn shown(&self) -> Value;
    fn delete(&mut self);
    fn with_id(self, id: &str) -> Self;
}

enum Change {
    /// Adds to a list, and replaces anything else.
    Add(Value),
    Replace(Value),
    /// With the entries of a list that go. All go if there are none.
    Remove(Value),
}

/// A field as a change names it, such as `active`, `emails[type eq "work"].value` or `members[value eq "7"]`.
struct Field {
    /// In small letters.
    name: String,
    /// The value in the brackets.
    chosen: Option<String>,
}

impl Field {
    fn read(path: &str) -> Result<Self, Problem> {
        // Some providers write the schema before the field.
        let path = [MEMBER, GROUP]
            .iter()
            .find_map(|schema| {
                let (before, rest) = path.split_at_checked(schema.len())?;
                let rest = rest.strip_prefix(':')?;
                before.eq_ignore_ascii_case(schema).then_some(rest)
            })
            .unwrap_or(path);
        let Some((name, rest)) = path.split_once('[') else {
            let name = path.to_ascii_lowercase();
            return Ok(Self { name, chosen: None });
        };
        let unreadable = || Problem {
            kind: Some("invalidPath"),
            ..Problem::new(
                StatusCode::BAD_REQUEST,
                format!("cannot read the path {path}"),
            )
        };
        let (condition, _) = rest.rsplit_once(']').ok_or_else(unreadable)?;
        let (_, value) = read_condition(condition).ok_or_else(unreadable)?;
        Ok(Self {
            name: name.to_ascii_lowercase(),
            chosen: Some(value),
        })
    }
}

/// Reads `field eq "value"`.
fn read_condition(text: &str) -> Option<(String, String)> {
    let (field, rest) = text.trim().split_once(' ')?;
    let (operator, value) = rest.trim_start().split_once(' ')?;
    if !operator.eq_ignore_ascii_case("eq") {
        return None;
    }
    // A string in quotes is JSON, also with its escapes.
    let value: Value = serde_json::from_str(value.trim()).ok()?;
    let value = match value {
        Value::String(text) => text,
        other => other.to_string(),
    };
    Some((field.to_ascii_lowercase(), value))
}

fn text(value: &Value) -> Result<String, Problem> {
    let text = value
        .as_str()
        .ok_or_else(|| Problem::bad_value("a text is expected"))?;
    match text.len() <= LONGEST_TEXT_BYTES {
        true => Ok(text.to_owned()),
        false => Err(Problem::bad_value("a text is too long")),
    }
}

/// Microsoft writes `"False"`.
fn flag(value: &Value) -> Result<bool, Problem> {
    match value {
        Value::Bool(flag) => Ok(*flag),
        Value::String(text) if text.eq_ignore_ascii_case("true") => Ok(true),
        Value::String(text) if text.eq_ignore_ascii_case("false") => Ok(false),
        _ => Err(Problem::bad_value("true or false is expected")),
    }
}

/// The `value` of each entry of a list, or of a single one.
fn values(list: &Value) -> Result<Vec<String>, Problem> {
    let one = std::slice::from_ref(list);
    let entries = match list {
        Value::Null => &[],
        Value::Array(entries) => &entries[..],
        _ => one,
    };
    let value = |entry: &Value| match entry {
        Value::Object(entry) => text(entry.get("value").unwrap_or(&Value::Null)),
        entry => text(entry),
    };
    entries.iter().map(value).collect()
}

impl Change {
    /// For a field that has one value.
    fn value(&self) -> Option<&Value> {
        match self {
            Self::Add(value) | Self::Replace(value) => Some(value).filter(|it| !it.is_null()),
            Self::Remove(_) => None,
        }
    }

    fn of_list(
        &self,
        old: impl IntoIterator<Item = String>,
        chosen: Option<&String>,
    ) -> Result<BTreeSet<String>, Problem> {
        let mut list: BTreeSet<String> = old.into_iter().collect();
        match self {
            Self::Add(value) => list.extend(values(value)?),
            Self::Replace(value) => list = values(value)?.into_iter().collect(),
            Self::Remove(value) => {
                let gone: Vec<_> = values(value)?.into_iter().chain(chosen.cloned()).collect();
                match gone.is_empty() {
                    true => list.clear(),
                    false => list.retain(|entry| !gone.contains(entry)),
                }
            }
        }
        Ok(list)
    }
}

impl Resource for Member {
    const PATH: &'static str = "Users";

    fn new() -> Self {
        Self {
            id: new_id(),
            user_name: String::new(),
            external_id: None,
            emails: Vec::new(),
            is_active: true,
            is_deleted: false,
        }
    }

    fn set(&mut self, field: &Field, change: &Change) -> Result<(), Problem> {
        match &*field.name {
            "username" => {
                self.user_name = change.value().map(text).transpose()?.unwrap_or_default()
            }
            "externalid" => self.external_id = change.value().map(text).transpose()?,
            // Nobody is let in by a field that is gone.
            "active" => self.is_active = change.value().map(flag).transpose()?.unwrap_or(false),
            // Such as the one for work. Only the addresses are kept, so it replaces all of them.
            "emails" if field.chosen.is_some() => {
                self.emails = change.value().map(values).transpose()?.unwrap_or_default();
            }
            "emails" => {
                let emails = change.of_list(self.emails.drain(..), None)?;
                self.emails = emails.into_iter().collect();
            }
            _ => {}
        }
        Ok(())
    }

    fn check(&self) -> Result<(), Problem> {
        match (self.user_name.is_empty(), self.emails.len()) {
            (true, _) => Err(Problem::bad_value("userName is missing")),
            (_, MOST_EMAILS..) => Err(Problem::bad_value("too many e-mail addresses")),
            _ => Ok(()),
        }
    }

    fn has(&self, field: &str, value: &str) -> Option<bool> {
        match field {
            "id" => Some(self.id == value),
            "username" => Some(self.user_name.eq_ignore_ascii_case(value)),
            "externalid" => Some(self.external_id.as_deref() == Some(value)),
            "emails" | "emails.value" => {
                Some(self.emails.iter().any(|it| it.eq_ignore_ascii_case(value)))
            }
            _ => None,
        }
    }

    fn is_same(&self, other: &Self) -> bool {
        self.user_name.eq_ignore_ascii_case(&other.user_name)
    }

    fn shown(&self) -> Value {
        let emails = self.emails.iter().enumerate();
        let emails = emails.map(|(at, value)| json!({ "value": value, "primary": at == 0 }));
        json!({
            "schemas": [MEMBER],
            "userName": self.user_name,
            "active": self.is_active,
            "emails": emails.collect::<Vec<_>>(),
            "externalId": self.external_id,
        })
    }

    fn delete(&mut self) {
        self.is_deleted = true;
    }

    fn with_id(self, id: &str) -> Self {
        let id = id.to_owned();
        Self { id, ..self }
    }
}

impl Resource for Group {
    const PATH: &'static str = "Groups";

    fn new() -> Self {
        Self {
            id: new_id(),
            name: String::new(),
            external_id: None,
            members: BTreeSet::new(),
            is_deleted: false,
        }
    }

    fn set(&mut self, field: &Field, change: &Change) -> Result<(), Problem> {
        match &*field.name {
            "displayname" => self.name = change.value().map(text).transpose()?.unwrap_or_default(),
            "externalid" => self.external_id = change.value().map(text).transpose()?,
            "members" => {
                let old = std::mem::take(&mut self.members);
                self.members = change.of_list(old, field.chosen.as_ref())?;
            }
            _ => {}
        }
        Ok(())
    }

    fn check(&self) -> Result<(), Problem> {
        match (self.name.is_empty(), self.members.len() > MOST_MEMBERS) {
            (true, _) => Err(Problem::bad_value("displayName is missing")),
            (_, true) => Err(Problem::new(
                StatusCode::PAYLOAD_TOO_LARGE,
                format!(
                    "a group can have {MOST_MEMBERS} people. Send only those that the SIEM needs"
                ),
            )),
            _ => Ok(()),
        }
    }

    fn has(&self, field: &str, value: &str) -> Option<bool> {
        match field {
            "id" => Some(self.id == value),
            "displayname" => Some(self.name.eq_ignore_ascii_case(value)),
            "externalid" => Some(self.external_id.as_deref() == Some(value)),
            "members" | "members.value" => Some(self.members.contains(value)),
            _ => None,
        }
    }

    fn is_same(&self, other: &Self) -> bool {
        self.name == other.name
    }

    fn shown(&self) -> Value {
        let members = self.members.iter().map(|id| json!({ "value": id }));
        json!({
            "schemas": [GROUP],
            "displayName": self.name,
            "members": members.collect::<Vec<_>>(),
            "externalId": self.external_id,
        })
    }

    fn delete(&mut self) {
        self.is_deleted = true;
    }

    fn with_id(self, id: &str) -> Self {
        let id = id.to_owned();
        Self { id, ..self }
    }
}

impl Caller {
    fn show(&self, entry: &impl Resource) -> Value {
        self.show_without(entry, "")
    }

    /// `excluded` has names of fields with commas between them.
    fn show_without<T: Resource>(&self, entry: &T, excluded: &str) -> Value {
        let mut shown = entry.shown();
        shown["id"] = json!(entry.id());
        shown["meta"] = json!({
            "resourceType": T::PATH.trim_end_matches('s'),
            "location": format!("{}/{}/{}", self.address, T::PATH, entry.id()),
        });
        if let Some(fields) = shown.as_object_mut() {
            let is_excluded = |name: &str| {
                let mut excluded = excluded.split(',');
                excluded.any(|it| it.trim().eq_ignore_ascii_case(name))
            };
            // The standard shows no fields that are empty.
            fields.retain(|name, value| !value.is_null() && (name == "id" || !is_excluded(name)));
        }
        shown
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Search {
    filter: Option<String>,
    /// The first is 1. Less counts as 1.
    start_index: Option<i64>,
    count: Option<i64>,
    #[serde(default)]
    excluded_attributes: String,
}

async fn list<T: Resource>(caller: Caller, Query(search): Query<Search>) -> Answer {
    let mut all: Vec<T> = caller.directory.all().await?;
    if let Some(filter) = &search.filter {
        let unreadable = || Problem {
            kind: Some("invalidFilter"),
            ..Problem::new(
                StatusCode::BAD_REQUEST,
                "only a search for one field with one exact value is possible",
            )
        };
        let (field, value) = read_condition(filter).ok_or_else(unreadable)?;
        if T::new().has(&field, &value).is_none() {
            return Err(unreadable());
        }
        all.retain(|entry| entry.has(&field, &value) == Some(true));
    }
    let start = usize::try_from(search.start_index.unwrap_or(1))
        .unwrap_or(1)
        .max(1);
    let wanted = search
        .count
        .map(|count| usize::try_from(count).unwrap_or(0));
    let count = wanted.unwrap_or(LONGEST_PAGE).min(LONGEST_PAGE);
    let page: Vec<_> = all
        .iter()
        .skip(start - 1)
        .take(count)
        .map(|entry| caller.show_without(entry, &search.excluded_attributes))
        .collect();
    let body = json!({
        "schemas": ["urn:ietf:params:scim:api:messages:2.0:ListResponse"],
        "totalResults": all.len(),
        "startIndex": start,
        "itemsPerPage": page.len(),
        "Resources": page,
    });
    Ok(scim(StatusCode::OK, &body))
}

/// `entry` as the fields say. What they do not mention is as in a new one.
fn filled<T: Resource>(mut entry: T, fields: Map<String, Value>) -> Result<T, Problem> {
    for (name, value) in fields {
        entry.set(&Field::read(&name)?, &Change::Replace(value))?;
    }
    entry.check()?;
    Ok(entry)
}

async fn add<T: Resource>(caller: Caller, Json(fields): Json<Map<String, Value>>) -> Answer {
    let new = filled(T::new(), fields)?;
    let all: Vec<T> = caller.directory.all().await?;
    if all.iter().any(|entry| entry.is_same(&new)) {
        return Err(Problem {
            kind: Some("uniqueness"),
            ..Problem::new(StatusCode::CONFLICT, "there is already one with this name")
        });
    }
    caller.directory.add(&new).await?;
    Ok(scim(StatusCode::CREATED, &caller.show(&new)))
}

#[derive(Deserialize)]
struct Which {
    id: String,
}

async fn show<T: Resource>(
    caller: Caller,
    Path(Which { id }): Path<Which>,
    Query(search): Query<Search>,
) -> Answer {
    let entry: Option<T> = caller.directory.find(&id).await?;
    let entry = entry.ok_or_else(Problem::not_found)?;
    let shown = caller.show_without(&entry, &search.excluded_attributes);
    Ok(scim(StatusCode::OK, &shown))
}

async fn replace<T: Resource>(
    caller: Caller,
    Path(Which { id }): Path<Which>,
    Json(fields): Json<Map<String, Value>>,
) -> Answer {
    change::<T>(&caller, &id, |_| filled(T::new(), fields.clone())).await
}

#[derive(Deserialize)]
struct Patch {
    #[serde(rename = "Operations")]
    operations: Vec<Operation>,
}

#[derive(Clone, Deserialize)]
struct Operation {
    op: String,
    path: Option<String>,
    #[serde(default)]
    value: Value,
}

async fn patch<T: Resource>(
    caller: Caller,
    Path(Which { id }): Path<Which>,
    Json(patch): Json<Patch>,
) -> Answer {
    change::<T>(&caller, &id, |entry| {
        let mut entry = entry.clone();
        for operation in patch.operations.clone() {
            apply(&mut entry, operation)?;
        }
        entry.check()?;
        Ok(entry)
    })
    .await
}

fn apply(entry: &mut impl Resource, operation: Operation) -> Result<(), Problem> {
    let Operation { op, path, value } = operation;
    let change = match &*op.to_ascii_lowercase() {
        "add" => Change::Add,
        "replace" => Change::Replace,
        "remove" => Change::Remove,
        _ => return Err(Problem::bad_value(format!("there is no operation {op}"))),
    };
    match (path, value) {
        (Some(path), value) => entry.set(&Field::read(&path)?, &change(value)),
        // Without a path, the value has several fields.
        (None, Value::Object(fields)) => fields
            .into_iter()
            .try_for_each(|(name, value)| entry.set(&Field::read(&name)?, &change(value))),
        (None, _) => Err(Problem::bad_value("the operation says no field")),
    }
}

async fn change<T: Resource>(
    caller: &Caller,
    id: &str,
    new: impl Fn(&T) -> Result<T, Problem>,
) -> Answer {
    let directory = &caller.directory;
    let changed = directory
        .try_change(id, |old: &T| new(old).map(|new| new.with_id(id)))
        .await?;
    let changed = changed.ok_or_else(Problem::not_found)?;
    Ok(scim(StatusCode::OK, &caller.show(&changed)))
}

async fn delete<T: Resource>(caller: Caller, Path(Which { id }): Path<Which>) -> Answer {
    let gone = caller
        .directory
        .try_change(&id, |old: &T| {
            let mut gone = old.clone();
            gone.delete();
            Ok::<_, Problem>(gone)
        })
        .await?;
    gone.ok_or_else(Problem::not_found)?;
    Ok(StatusCode::NO_CONTENT.into_response())
}

async fn config(_: Caller) -> Response {
    let supported = |is_supported: bool| json!({ "supported": is_supported });
    let body = json!({
        "schemas": ["urn:ietf:params:scim:schemas:core:2.0:ServiceProviderConfig"],
        "patch": supported(true),
        "bulk": { "supported": false, "maxOperations": 0, "maxPayloadSize": 0 },
        "filter": { "supported": true, "maxResults": LONGEST_PAGE },
        "changePassword": supported(false),
        "sort": supported(false),
        "etag": supported(false),
        "authenticationSchemes": [{
            "type": "oauthbearertoken", "name": "Bearer token",
            "description": "The token that the page shows once",
        }],
    });
    scim(StatusCode::OK, &body)
}

async fn resource_types(_: Caller) -> Response {
    let kind = |name: &str, schema: &str| {
        json!({
            "schemas": ["urn:ietf:params:scim:schemas:core:2.0:ResourceType"],
            "id": name, "name": name, "endpoint": format!("/{name}s"), "schema": schema,
        })
    };
    let all = [kind("User", MEMBER), kind("Group", GROUP)];
    let body = json!({
        "schemas": ["urn:ietf:params:scim:api:messages:2.0:ListResponse"],
        "totalResults": all.len(), "startIndex": 1, "itemsPerPage": all.len(), "Resources": all,
    });
    scim(StatusCode::OK, &body)
}
