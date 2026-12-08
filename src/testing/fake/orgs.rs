//! [`FakeWorkos`]'s organization selection, and the continuations a code exchange or a selection
//! can answer with (C7). The bodies are the ones the C0 spike measured on WorkOS
//! (`docs/research/spike-signin.md`). `email_verification_required` goes through the code half
//! ([`signin`](super::signin)), so the verify-email grant accepts its pending token.

use std::collections::{BTreeMap, HashMap, VecDeque};

use http::StatusCode;
use serde_json::{Value, json};

use super::{FakeWorkos, State};
use crate::testing::TokenBuilder;

/// What a code exchange or an organization selection answers instead of tokens, queued with
/// [`FakeWorkos::next_code_exchange`] or [`FakeWorkos::next_organization_selection`].
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Continue {
    /// `403 email_verification_required`, with `email` and `email_verification_id` and no
    /// `user`, as WorkOS sends it.
    VerifyEmail,
    /// `403 mfa_challenge` with one TOTP factor, `auth_factor_fake`. The TOTP grant takes
    /// `123456` for it.
    TwoFactor,
    /// `403 mfa_enrollment` with the `user`: the user must enrol a TOTP factor
    /// (`POST /user_management/users/{id}/auth_factors`) and answer its challenge.
    TwoFactorEnrol,
    /// `400 sso_required` (OAuth-shaped) naming these SSO connections.
    SsoRequired(Vec<String>),
    /// `403 organization_authentication_methods_required` with these methods, such as
    /// `[("password", false), ("google_oauth", true)]`.
    AuthMethods(Vec<(String, bool)>),
    /// `400 invalid_pending_authentication_token`: WorkOS no longer knows the pending sign-in.
    PendingExpired,
    /// `403 radar_email_challenge` with the `radar_challenge_id` and the `user`: Radar emailed the
    /// user a code ([`FakeWorkos::last_radar_code`]), which the Radar email-challenge grant takes
    /// (C8). Modelled on the reference: Radar for the API is a preview.
    Radar,
    /// `403 policy_denied` with a `radar_detection_id`: Radar blocked the attempt (C8).
    PolicyDenied,
}

/// The fake's organizations and queued continuations.
#[derive(Debug, Default)]
pub(super) struct Orgs {
    /// Each user's organizations, by WorkOS user ID.
    organizations: HashMap<String, Vec<(String, String)>>,
    code_exchanges: VecDeque<Continue>,
    password_grants: VecDeque<Continue>,
    organization_selections: VecDeque<Continue>,
    email_verifications: VecDeque<Continue>,
    /// Pending authentication tokens the fake issued and not yet used, to their user.
    pending: HashMap<String, String>,
    issued: u64,
}

impl FakeWorkos {
    /// Makes user `workos_id` a member of `organizations` (ID and name). With one, the user's
    /// code exchange signs in to it (its `org_id` claim). With more, it answers
    /// `organization_selection_required` listing them, and
    /// `POST /user_management/authenticate` with the organization-selection grant signs them in
    /// to the chosen one (its `org_id` claim).
    #[must_use]
    pub fn organizations<I, A, B>(self, workos_id: impl Into<String>, organizations: I) -> Self
    where
        I: IntoIterator<Item = (A, B)>,
        A: Into<String>,
        B: Into<String>,
    {
        let organizations = organizations
            .into_iter()
            .map(|(id, name)| (id.into(), name.into()))
            .collect();
        self.state()
            .orgs
            .organizations
            .insert(workos_id.into(), organizations);
        self
    }

    /// Queues what the next authorization-code exchange answers instead of tokens, for the user
    /// the code names (the code is the user ID, else the first user).
    pub fn next_code_exchange(&self, answer: Continue) {
        self.state().orgs.code_exchanges.push_back(answer);
    }

    /// Queues what the next password grant with the right password answers instead of tokens
    /// (such as `sso_required` for an email whose domain has SSO).
    pub fn next_password_grant(&self, answer: Continue) {
        self.state().orgs.password_grants.push_back(answer);
    }

    /// Queues what the next valid organization selection answers instead of tokens.
    pub fn next_organization_selection(&self, answer: Continue) {
        self.state().orgs.organization_selections.push_back(answer);
    }

    /// Queues what the next email-verification grant with the right code answers instead of
    /// tokens, such as [`Continue::TwoFactor`] for a user whose organization requires MFA: the
    /// sign-in goes on from the verify-email step to the next one.
    pub fn next_email_verification(&self, answer: Continue) {
        self.state().orgs.email_verifications.push_back(answer);
    }
}

/// Adds `organization` to `user`'s memberships (an accepted invitation), named after its ID.
pub(super) fn add_membership(state: &mut State, user: &str, organization: &str) {
    let memberships = state.orgs.organizations.entry(user.to_owned()).or_default();
    if !memberships.iter().any(|(id, _)| id == organization) {
        memberships.push((organization.to_owned(), organization.to_owned()));
    }
}

/// The grants this module answers (a code exchange with a queued continuation or several
/// organizations, and organization selection), or `None` for the others.
pub(super) fn authenticate(state: &mut State, body: Option<&Value>) -> Option<(StatusCode, Value)> {
    state.orgs_authenticate(body)
}

/// The answer for `user` once a grant has checked their credentials (the password grant): a
/// queued [`next_password_grant`](FakeWorkos::next_password_grant), else as WorkOS does for the
/// user's [`organizations`](FakeWorkos::organizations): none, tokens; one, tokens for it (its
/// `org_id` claim); several, `organization_selection_required`.
pub(super) fn sign_in(state: &mut State, user: &str) -> (StatusCode, Value) {
    if let Some(answer) = state.orgs.password_grants.pop_front() {
        return state.continuation(user, &answer);
    }
    memberships(state, user)
}

/// The answer once the email-verification grant has checked its code: a queued
/// [`next_email_verification`](FakeWorkos::next_email_verification), else [`memberships`].
pub(super) fn verified(state: &mut State, user: &str) -> (StatusCode, Value) {
    if let Some(answer) = state.orgs.email_verifications.pop_front() {
        return state.continuation(user, &answer);
    }
    memberships(state, user)
}

/// Tokens for `user` as WorkOS signs them in once every step is done: for their one organization
/// (its `org_id` claim), or `organization_selection_required` for several.
pub(super) fn memberships(state: &mut State, user: &str) -> (StatusCode, Value) {
    match state.orgs.organizations.get(user).map(Vec::as_slice) {
        Some([(organization, _)]) => {
            let token = TokenBuilder::new(user.to_owned()).org(organization.clone());
            state.grant(token)
        }
        Some([_, _, ..]) => state.select_organization(user),
        _ => state.grant(TokenBuilder::new(user.to_owned())),
    }
}

impl State {
    fn orgs_authenticate(&mut self, body: Option<&Value>) -> Option<(StatusCode, Value)> {
        let field = |key: &str| body.and_then(|b| b.get(key)).and_then(Value::as_str);
        match field("grant_type")? {
            "authorization_code" => {
                let code = field("code").unwrap_or_default();
                let user = self
                    .users
                    .iter()
                    .find(|user| user.workos_id == code)
                    .or_else(|| self.users.first())?
                    .workos_id
                    .clone();
                if let Some(answer) = self.orgs.code_exchanges.pop_front() {
                    return Some(self.continuation(&user, &answer));
                }
                match self.orgs.organizations.get(&user)?.as_slice() {
                    [] => None,
                    // One membership: WorkOS signs in to it.
                    [(organization, _)] => {
                        let token = TokenBuilder::new(user.clone()).org(organization.clone());
                        Some(self.grant(token))
                    }
                    _ => Some(self.select_organization(&user)),
                }
            }
            "urn:workos:oauth:grant-type:organization-selection" => {
                let token = field("pending_authentication_token").unwrap_or_default();
                let organization = field("organization_id").unwrap_or_default().to_owned();
                Some(self.organization_selection(token, &organization))
            }
            _ => None,
        }
    }

    fn organization_selection(&mut self, token: &str, organization: &str) -> (StatusCode, Value) {
        let Some(user) = self.orgs.pending.get(token).cloned() else {
            return pending_expired();
        };
        let member = self
            .orgs
            .organizations
            .get(&user)
            .is_some_and(|organizations| organizations.iter().any(|(id, _)| id == organization));
        if !member {
            return (
                StatusCode::BAD_REQUEST,
                json!({
                    "code": "invalid_organization_id",
                    "message": format!("The organization_id '{organization}' is invalid and may no longer exist."),
                }),
            );
        }
        // Single use, like WorkOS's.
        self.orgs.pending.remove(token);
        if let Some(answer) = self.orgs.organization_selections.pop_front() {
            return self.continuation(&user, &answer);
        }
        self.grant(TokenBuilder::new(user).org(organization))
    }

    /// `403 organization_selection_required` for `user`.
    fn select_organization(&mut self, user: &str) -> (StatusCode, Value) {
        let token = self.pending_token(user);
        let organizations: Vec<Value> = self.orgs.organizations[user]
            .iter()
            .map(|(id, name)| json!({ "id": id, "name": name }))
            .collect();
        (
            StatusCode::FORBIDDEN,
            json!({
                "code": "organization_selection_required",
                "message": "The user must choose an organization to finish their authentication.",
                "pending_authentication_token": token,
                "user": self.user_for(user),
                "organizations": organizations,
            }),
        )
    }

    fn continuation(&mut self, user: &str, answer: &Continue) -> (StatusCode, Value) {
        let user_json = self.user_for(user);
        let email = user_json["email"].clone();
        match answer {
            Continue::VerifyEmail => {
                let profile = self.users.iter().find(|u| u.workos_id == user).cloned();
                match profile {
                    Some(profile) => super::signin::verification_required(self, &profile),
                    None => pending_expired(),
                }
            }
            Continue::TwoFactor => {
                let token = self.pending_token(user);
                (
                    StatusCode::FORBIDDEN,
                    json!({
                        "code": "mfa_challenge",
                        "message": "The user must complete an MFA challenge to finish authenticating.",
                        "pending_authentication_token": token,
                        "authentication_factors": [
                            { "object": "authentication_factor", "id": "auth_factor_fake", "type": "totp" },
                        ],
                        "user": user_json,
                    }),
                )
            }
            Continue::TwoFactorEnrol => {
                let token = self.pending_token(user);
                (
                    StatusCode::FORBIDDEN,
                    json!({
                        "code": "mfa_enrollment",
                        "message": "The user must enroll in MFA to finish authenticating.",
                        "pending_authentication_token": token,
                        "user": user_json,
                    }),
                )
            }
            Continue::SsoRequired(connection_ids) => (
                StatusCode::BAD_REQUEST,
                json!({
                    "error": "sso_required",
                    "error_description": "User must authenticate using one of the matching connections.",
                    "email": email,
                    "connection_ids": connection_ids,
                }),
            ),
            Continue::AuthMethods(methods) => {
                let methods: BTreeMap<&str, bool> = methods
                    .iter()
                    .map(|(name, on)| (name.as_str(), *on))
                    .collect();
                (
                    StatusCode::FORBIDDEN,
                    json!({
                        "error": "organization_authentication_methods_required",
                        "error_description": "The organization requires a different authentication method.",
                        "email": email,
                        "sso_connection_ids": [],
                        "auth_methods": methods,
                    }),
                )
            }
            Continue::PendingExpired => pending_expired(),
            Continue::Radar => {
                let token = self.pending_token(user);
                let address = email.as_str().unwrap_or_default().to_owned();
                let challenge = super::radar::challenge(self, &token, &address);
                (
                    StatusCode::FORBIDDEN,
                    json!({
                        "code": "radar_email_challenge",
                        "message": "The user must complete a Radar challenge to finish authenticating.",
                        "pending_authentication_token": token,
                        "radar_challenge_id": challenge,
                        "user": user_json,
                    }),
                )
            }
            Continue::PolicyDenied => super::radar::policy_denied(),
        }
    }

    /// A new pending authentication token for `user`.
    fn pending_token(&mut self, user: &str) -> String {
        self.orgs.issued += 1;
        let token = format!("pending_fake_{}", self.orgs.issued);
        self.orgs.pending.insert(token.clone(), user.to_owned());
        token
    }
}

/// The user a pending token the fake issued (and not yet used) belongs to.
pub(super) fn pending_user(state: &State, token: &str) -> Option<String> {
    state.orgs.pending.get(token).cloned()
}

/// Uses up a pending token: WorkOS's work once.
pub(super) fn use_pending(state: &mut State, token: &str) {
    state.orgs.pending.remove(token);
}

pub(super) fn pending_expired() -> (StatusCode, Value) {
    (
        StatusCode::BAD_REQUEST,
        json!({
            "code": "invalid_pending_authentication_token",
            "message": "The pending authentication token has expired or is invalid.",
        }),
    )
}
