//! The fake's users and invitations (`docs/design/custom-signin.md` §9, C4): creating, listing and
//! updating users, and WorkOS invitations accepted at the password or magic-code grant.
//!
//! It models what the C0 spike measured on WorkOS staging (`docs/research/spike-signin.md`):
//!
//! - **sending an invitation creates the user at once**, unverified and without a password, so
//!   `create_user` for that email answers `400 user_creation_error` / `email_not_available`;
//! - a taken email is that same body; a malformed one is `422 invalid_request_parameters` with
//!   `email_required`;
//! - a grant with a pending invitation's token accepts it, adds its organization membership (with
//!   its role), and, within 10 minutes of the invitation email, verifies the email (no
//!   verification step). [`FakeWorkos::stale_invitations`] models the email sent longer ago.
//!
//! What staging didn't show: WorkOS's answer to a grant with a bad invitation token. The fake
//! guesses `404 entity_not_found` for an unknown token and `400 invite_not_pending` (the code the
//! spike saw when revoking an accepted invitation) for a used one; the crate checks the
//! invitation before the grant, so neither is reached through it.

use std::collections::HashMap;

use http::{Method, StatusCode};
use serde_json::{Value, json};

use super::{FakeWorkos, State, TIMESTAMP, not_found, user_json};
use crate::store::Profile;

/// The password `create_user` and `update_user` refuse, with WorkOS's `password_strength_error`.
const WEAK_PASSWORD: &str = "weak";

/// When the fake's invitations expire (a fixed time: the fake has no clock).
const EXPIRES_AT: &str = "2026-01-08T00:00:00.000Z";

/// The fake's invitations, and the roles their memberships got.
#[derive(Debug, Default)]
pub(super) struct Invites {
    /// Invitations by token.
    by_token: HashMap<String, Invite>,
    /// Membership roles by `(user, organization)`, minted as the `role` claim.
    roles: HashMap<(String, String), String>,
    /// The invitation emails went out more than 10 minutes ago: accepting no longer verifies.
    stale: bool,
    issued: u64,
}

#[derive(Debug)]
struct Invite {
    id: String,
    email: String,
    organization_id: Option<String>,
    role: Option<String>,
    accepted_user: Option<String>,
}

impl FakeWorkos {
    /// Sends a WorkOS invitation to `email` (no organization) and returns its token. Like WorkOS,
    /// it creates the user at once (unverified, no password) unless one has the email.
    pub fn invite(&self, email: &str) -> String {
        self.state().invite(email, None)
    }

    /// Sends an invitation to `email` to join `organization_id` as `role`, and returns its token.
    /// Accepting it adds the membership: the grant's token carries the `org_id` and `role` claims
    /// (with other memberships too, the grant answers `organization_selection_required`, as for
    /// [`organizations`](Self::organizations)).
    pub fn invite_to(&self, email: &str, organization_id: &str, role: &str) -> String {
        self.state()
            .invite(email, Some((organization_id.to_owned(), role.to_owned())))
    }

    /// Whether the invitation behind `token` was accepted.
    pub fn invitation_accepted(&self, token: &str) -> bool {
        self.state()
            .invites
            .by_token
            .get(token)
            .is_some_and(|invite| invite.accepted_user.is_some())
    }

    /// The invitation emails went out more than 10 minutes ago: a grant that accepts one no
    /// longer verifies the email, so an unverified user gets `email_verification_required`.
    #[must_use]
    pub fn stale_invitations(self) -> Self {
        self.state().invites.stale = true;
        self
    }

    /// The password of user `workos_id`, as the last create, update or reset set it. `None` for
    /// a user without one, or with an imported hash ([`password_hash_of`](Self::password_hash_of)).
    pub fn password_of(&self, workos_id: &str) -> Option<String> {
        match self.state().passwords.get(workos_id)? {
            Credential::Plain(password) => Some(password.clone()),
            Credential::Hashed(_) => None,
        }
    }

    /// The password hash user `workos_id` was created (or updated) with, as `password_hash` and
    /// `password_hash_type`: a migration's import. `None` once a reset or an update set a
    /// password.
    pub fn password_hash_of(&self, workos_id: &str) -> Option<ImportedPasswordHash> {
        match self.state().passwords.get(workos_id)? {
            Credential::Hashed(hash) => Some(hash.clone()),
            Credential::Plain(_) => None,
        }
    }
}

/// A password hash WorkOS imported with a user (`password_hash`, `password_hash_type`), as
/// [`FakeWorkos::password_hash_of`] returns it.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct ImportedPasswordHash {
    /// The hash, such as Laravel's `$2y$12$…`.
    pub hash: String,
    /// WorkOS's hash type, such as `bcrypt`.
    pub hash_type: String,
}

/// A user's password at the fake: as sent, or a hash WorkOS imported.
#[derive(Clone, Debug)]
pub(super) enum Credential {
    Plain(String),
    Hashed(ImportedPasswordHash),
}

impl Credential {
    /// Whether `password` signs in: equal to a plain one, or matching a `bcrypt` hash (Laravel's
    /// `$2y$` included). Other hash types never match: the fake doesn't implement them.
    pub(super) fn matches(&self, password: &str) -> bool {
        match self {
            Self::Plain(known) => known == password,
            Self::Hashed(hash) => {
                hash.hash_type == "bcrypt" && bcrypt::verify(password, &hash.hash).unwrap_or(false)
            }
        }
    }

    /// The credential a create or update body sets: `password`, else `password_hash` with its
    /// `password_hash_type`.
    fn from_body(body: Option<&Value>) -> Option<Self> {
        if let Some(password) = field(body, "password") {
            return Some(Self::Plain(password.to_owned()));
        }
        let hash = field(body, "password_hash")?;
        Some(Self::Hashed(ImportedPasswordHash {
            hash: hash.to_owned(),
            hash_type: field(body, "password_hash_type")
                .unwrap_or_default()
                .to_owned(),
        }))
    }
}

impl State {
    fn invite(&mut self, email: &str, organization: Option<(String, String)>) -> String {
        self.invites.issued += 1;
        let n = self.invites.issued;
        if !self
            .users
            .iter()
            .any(|u| u.email.eq_ignore_ascii_case(email))
        {
            let mut user = crate::testing::profile(format!("user_invited_{n}"), email);
            user.email_verified = false;
            self.users.push(user);
        }
        let token = format!("invitation_token_fake_{n}");
        let (organization_id, role) = organization.unzip();
        self.invites.by_token.insert(
            token.clone(),
            Invite {
                id: format!("invitation_fake_{n}"),
                email: email.to_owned(),
                organization_id,
                role,
                accepted_user: None,
            },
        );
        token
    }
}

/// The token of the grant with the user's role in the token's organization, if a membership from
/// an invitation gave one.
pub(super) fn with_role(state: &State, token: super::TokenBuilder) -> super::TokenBuilder {
    let claims = token.claims();
    let role = claims.org_id.as_ref().and_then(|org| {
        state
            .invites
            .roles
            .get(&(claims.sub.clone(), org.clone()))
            .cloned()
    });
    match role {
        Some(role) => token.role(role),
        None => token,
    }
}

/// Accepts the invitation behind `token` (empty: none) for `user`, at a grant whose credentials
/// checked out. `Ok(true)` when it verified the email; `Err` with WorkOS's answer for a bad token.
pub(super) fn accept(
    state: &mut State,
    user: &Profile,
    token: &str,
) -> Result<bool, (StatusCode, Value)> {
    if token.is_empty() {
        return Ok(false);
    }
    let stale = state.invites.stale;
    let Some(invite) = state.invites.by_token.get_mut(token) else {
        return Err(not_found("Invitation"));
    };
    if invite.accepted_user.is_some() {
        return Err((
            StatusCode::BAD_REQUEST,
            json!({ "code": "invite_not_pending", "message": "Invite is not pending." }),
        ));
    }
    if !invite.email.eq_ignore_ascii_case(&user.email) {
        return Err((
            StatusCode::BAD_REQUEST,
            json!({ "code": "invite_email_mismatch", "message": "The invitation is for another email." }),
        ));
    }
    invite.accepted_user = Some(user.workos_id.clone());
    if let (Some(organization), Some(role)) = (invite.organization_id.clone(), invite.role.clone())
    {
        super::orgs::add_membership(state, &user.workos_id, &organization);
        state
            .invites
            .roles
            .insert((user.workos_id.clone(), organization), role);
    }
    if stale {
        return Ok(false);
    }
    for profile in state
        .users
        .iter_mut()
        .filter(|u| u.workos_id == user.workos_id)
    {
        profile.email_verified = true;
    }
    Ok(true)
}

/// The routes this module serves, or `None`.
pub(super) fn route(
    state: &mut State,
    method: &Method,
    segments: &[&str],
    body: Option<&Value>,
) -> Option<(StatusCode, Value)> {
    Some(match (method, segments) {
        (&Method::POST, ["user_management", "users"]) => create_user(state, body),
        (&Method::GET, ["user_management", "users"]) => list_users(state),
        (&Method::PUT, ["user_management", "users", id]) => update_user(state, id, body),
        (&Method::GET, ["user_management", "invitations", "by_token", token]) => {
            find_invitation(state, token)
        }
        _ => return None,
    })
}

fn field<'a>(body: Option<&'a Value>, key: &str) -> Option<&'a str> {
    body.and_then(|b| b.get(key)).and_then(Value::as_str)
}

fn weak_password() -> (StatusCode, Value) {
    (
        StatusCode::BAD_REQUEST,
        json!({
            "code": "password_strength_error",
            "message": "Password does not meet strength requirements.",
            "errors": super::weak_password_rules(),
        }),
    )
}

/// `POST /user_management/users`.
fn create_user(state: &mut State, body: Option<&Value>) -> (StatusCode, Value) {
    let email = field(body, "email")
        .unwrap_or_default()
        .trim()
        .to_lowercase();
    if !email.contains('@') {
        return (
            StatusCode::UNPROCESSABLE_ENTITY,
            json!({
                "code": "invalid_request_parameters",
                "message": "Validation failed",
                "errors": [{ "code": "email_required", "message": "Email must be a valid email address." }],
            }),
        );
    }
    if state
        .users
        .iter()
        .any(|u| u.email.eq_ignore_ascii_case(&email))
    {
        return (
            StatusCode::BAD_REQUEST,
            json!({
                "message": "Could not create user.",
                "code": "user_creation_error",
                "errors": [{ "code": "email_not_available", "message": "This email is not available." }],
            }),
        );
    }
    if field(body, "password") == Some(WEAK_PASSWORD) {
        return weak_password();
    }
    state.invites.issued += 1;
    let n = state.invites.issued;
    let mut user = crate::testing::profile(format!("user_created_{n}"), email);
    user.email_verified = body
        .and_then(|b| b.get("email_verified"))
        .and_then(Value::as_bool)
        .unwrap_or(false);
    user.first_name = field(body, "first_name").map(str::to_owned);
    user.last_name = field(body, "last_name").map(str::to_owned);
    if let Some(credential) = Credential::from_body(body) {
        state.passwords.insert(user.workos_id.clone(), credential);
    }
    let mut answer = user_json(&user);
    answer["radar_auth_attempt_id"] = format!("radar_auth_attempt_fake_{n}").into();
    state.users.push(user);
    (StatusCode::CREATED, answer)
}

/// `GET /user_management/users`, filtered by `?email=`.
fn list_users(state: &State) -> (StatusCode, Value) {
    let email = url::form_urlencoded::parse(state.query.as_bytes())
        .find(|(key, _)| key == "email")
        .map(|(_, value)| value.into_owned());
    let data: Vec<Value> = state
        .users
        .iter()
        .filter(|u| {
            email
                .as_ref()
                .is_none_or(|e| u.email.eq_ignore_ascii_case(e))
        })
        .map(user_json)
        .collect();
    (
        StatusCode::OK,
        json!({ "object": "list", "data": data, "list_metadata": { "before": null, "after": null } }),
    )
}

/// `PUT /user_management/users/{id}`: the password, names and `email_verified`.
fn update_user(state: &mut State, id: &str, body: Option<&Value>) -> (StatusCode, Value) {
    if field(body, "password") == Some(WEAK_PASSWORD) {
        return weak_password();
    }
    let Some(user) = state.users.iter_mut().find(|u| u.workos_id == id) else {
        return not_found("User");
    };
    if let Some(first_name) = field(body, "first_name") {
        user.first_name = Some(first_name.to_owned());
    }
    if let Some(last_name) = field(body, "last_name") {
        user.last_name = Some(last_name.to_owned());
    }
    if let Some(verified) = body
        .and_then(|b| b.get("email_verified"))
        .and_then(Value::as_bool)
    {
        user.email_verified = verified;
    }
    let answer = user_json(user);
    if let Some(credential) = Credential::from_body(body) {
        state.passwords.insert(id.to_owned(), credential);
    }
    (StatusCode::OK, answer)
}

/// `GET /user_management/invitations/by_token/{token}`.
fn find_invitation(state: &State, token: &str) -> (StatusCode, Value) {
    let Some(invite) = state.invites.by_token.get(token) else {
        return not_found("Invitation");
    };
    let accepted = invite.accepted_user.is_some();
    (
        StatusCode::OK,
        json!({
            "object": "invitation",
            "id": invite.id,
            "email": invite.email,
            "state": if accepted { "accepted" } else { "pending" },
            "accepted_at": accepted.then_some(TIMESTAMP),
            "revoked_at": null,
            "expires_at": EXPIRES_AT,
            "organization_id": invite.organization_id,
            "inviter_user_id": null,
            "accepted_user_id": invite.accepted_user,
            "role_slug": invite.role,
            "created_at": TIMESTAMP,
            "updated_at": TIMESTAMP,
            "token": token,
            "accept_invitation_url": format!("https://fake.authkit.app/invite?invitation_token={token}"),
        }),
    )
}
