//! The fake's custom sign-in grants (`docs/design/custom-signin.md` §9): the password grant, and
//! the one-time codes of magic auth, email verification and its resend.
//!
//! It models what the C0 spike measured on WorkOS staging (`docs/research/spike-signin.md`):
//!
//! - an unknown email and a wrong password are the same `400 invalid_credentials`;
//! - an unverified user's grant answers `403 email_verification_required` with the email, the
//!   pending token and `email_verification_id`, and **no `user`**;
//! - `GET /user_management/email_verification/{id}` returns the code (and the `user_id`);
//! - a pending token is single use (`invalid_pending_authentication_token` after success).
//!
//! And what the live run measured (`docs/research/live-signin.md`):
//! - a resend issues a new code under a **new** verification ID; the old ID keeps returning its
//!   old code, which no longer works, and the same pending token accepts the new one;
//! - WorkOS allows 3 wrong codes **per code**: the 4th answers `one_time_code_too_many_attempts`,
//!   and so does the right code after it, until a new code (a resend, a new magic code);
//! - `magic_auth` for an unknown email creates the user (unverified) with the code, as WorkOS does
//!   while the dashboard allows sign-up. What it answers with sign-up off is unmeasured; a test
//!   that needs a refusal queues one with [`FakeWorkos::reply_once`];
//! - the magic grant for an email with no user is `404 entity_not_found`.

use std::collections::{HashMap, VecDeque};

use http::{Method, StatusCode};
use serde_json::{Value, json};

use super::{FakeWorkos, State, TIMESTAMP, not_found, user_json};
use crate::testing::TokenBuilder;

/// The code the fake issues unless [`FakeWorkos::next_code`] queued another.
pub(super) const DEFAULT_CODE: &str = "123456";

/// Wrong codes WorkOS accepts before it locks a pending sign-in (C0 spike).
const WRONG_CODES_ALLOWED: u8 = 3;

/// When the fake's codes expire, as WorkOS writes it (a fixed time: the fake has no clock).
const EXPIRES_AT: &str = "2026-01-01T00:10:00.000Z";

/// The fake's code state.
#[derive(Debug, Default)]
pub(super) struct Codes {
    /// Codes to issue next, before [`DEFAULT_CODE`].
    next: VecDeque<String>,
    /// The last magic code per email (lowercased).
    magic: HashMap<String, Attempts>,
    /// Email verifications by ID.
    verifications: HashMap<String, Verification>,
    /// Pending sign-ins by pending token.
    pending: HashMap<String, Pending>,
    /// One-shot replies: the next `method path` answers this instead.
    replies: Vec<(Method, String, StatusCode, Value)>,
    /// Counter for IDs and tokens.
    issued: u64,
}

#[derive(Debug)]
pub(super) struct Attempts {
    pub(super) code: String,
    wrong: u8,
    used: bool,
}

impl Attempts {
    pub(super) fn new(code: String) -> Self {
        Self {
            code,
            wrong: 0,
            used: false,
        }
    }

    /// Checks `given`: `Ok` once, else WorkOS's error code (its lock is per code).
    pub(super) fn check(&mut self, given: &str) -> Result<(), &'static str> {
        if self.wrong > WRONG_CODES_ALLOWED {
            return Err("one_time_code_too_many_attempts");
        }
        if self.used {
            return Err("one_time_code_previously_used");
        }
        if given != self.code {
            self.wrong += 1;
            return Err(if self.wrong > WRONG_CODES_ALLOWED {
                "one_time_code_too_many_attempts"
            } else {
                "invalid_one_time_code"
            });
        }
        self.used = true;
        Ok(())
    }
}

#[derive(Debug)]
struct Verification {
    user_id: String,
    email: String,
    code: String,
}

#[derive(Debug)]
struct Pending {
    user_id: String,
    /// Wrong codes since the user's last code was sent: WorkOS locks per code.
    wrong: u8,
    used: bool,
}

impl Codes {
    pub(super) fn code(&mut self) -> String {
        self.next
            .pop_front()
            .unwrap_or_else(|| DEFAULT_CODE.to_owned())
    }

    fn id(&mut self, prefix: &str) -> String {
        self.issued += 1;
        format!("{prefix}_fake_{}", self.issued)
    }
}

/// The one-time-code half of the fake (`signin` routes; the kit doesn't need the feature).
impl FakeWorkos {
    /// Queues the next code the fake issues (magic auth, email verification). Codes are
    /// `"123456"` otherwise.
    pub fn next_code(&self, code: impl Into<String>) {
        self.state().codes.next.push_back(code.into());
    }

    /// The last magic code sent to `email`: what the email held.
    pub fn last_magic_code(&self, email: &str) -> Option<String> {
        let state = self.state();
        state
            .codes
            .magic
            .get(&email.to_lowercase())
            .map(|attempts| attempts.code.clone())
    }

    /// The last email-verification code sent to `email`.
    pub fn last_verification_code(&self, email: &str) -> Option<String> {
        let state = self.state();
        let email = email.to_lowercase();
        state
            .codes
            .verifications
            .iter()
            .filter(|(_, v)| v.email.to_lowercase() == email)
            .max_by_key(|(id, _)| id_number(id))
            .map(|(_, v)| v.code.clone())
    }

    /// Answers the next `method path` request (such as `POST /user_management/magic_auth`) with
    /// `status` and the JSON `body`, once: a rate limit, an outage, a refusal.
    pub fn reply_once(&self, method: Method, path: &str, status: u16, body: Value) {
        let status = StatusCode::from_u16(status).expect("a valid HTTP status");
        self.state()
            .codes
            .replies
            .push((method, path.to_owned(), status, body));
    }
}

/// The ID's counter, for "last issued".
fn id_number(id: &str) -> u64 {
    id.rsplit('_')
        .next()
        .and_then(|n| n.parse().ok())
        .unwrap_or(0)
}

/// A queued one-shot reply for `method path`, if any.
pub(super) fn reply(state: &mut State, method: &Method, path: &str) -> Option<(StatusCode, Value)> {
    let replies = &mut state.codes.replies;
    let index = replies
        .iter()
        .position(|(m, p, _, _)| m == method && p == path)?;
    let (_, _, status, body) = replies.remove(index);
    Some((status, body))
}

/// The routes this module serves, or `None`.
pub(super) fn route(
    state: &mut State,
    method: &Method,
    segments: &[&str],
    body: Option<&Value>,
) -> Option<(StatusCode, Value)> {
    Some(match (method, segments) {
        (&Method::POST, ["user_management", "magic_auth"]) => magic_auth(state, body),
        (&Method::GET, ["user_management", "email_verification", id]) => {
            match state.codes.verifications.get(*id) {
                Some(v) => (
                    StatusCode::OK,
                    json!({
                        "object": "email_verification",
                        "id": id,
                        "user_id": v.user_id,
                        "email": v.email,
                        "expires_at": EXPIRES_AT,
                        "created_at": TIMESTAMP,
                        "updated_at": TIMESTAMP,
                        "code": v.code,
                    }),
                ),
                None => not_found("Email verification"),
            }
        }
        (&Method::POST, ["user_management", "users", id, "email_verification", "send"]) => {
            resend(state, id)
        }
        _ => return None,
    })
}

/// The grants this module serves, or `None`.
pub(super) fn authenticate(
    state: &mut State,
    grant: &str,
    body: Option<&Value>,
) -> Option<(StatusCode, Value)> {
    let field = |key: &str| {
        body.and_then(|b| b.get(key))
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned()
    };
    Some(match grant {
        "password" => password_grant(
            state,
            &field("email"),
            &field("password"),
            &field("invitation_token"),
        ),
        "urn:workos:oauth:grant-type:magic-auth:code" => magic_grant(
            state,
            &field("email"),
            &field("code"),
            &field("invitation_token"),
        ),
        "urn:workos:oauth:grant-type:email-verification:code" => verification_grant(
            state,
            &field("pending_authentication_token"),
            &field("code"),
        ),
        _ => return None,
    })
}

/// The password grant: the right password signs in, or asks an unverified user to verify first.
/// An unknown email, a user without a password and a wrong one read the same (C0 spike). An
/// `invitation_token` is accepted (C4's [`users`](super::users)).
fn password_grant(
    state: &mut State,
    email: &str,
    password: &str,
    invitation_token: &str,
) -> (StatusCode, Value) {
    let user = find_user(state, email).filter(|user| {
        state
            .passwords
            .get(&user.workos_id)
            .is_some_and(|known| known.matches(password))
    });
    let Some(user) = user else {
        return (
            StatusCode::BAD_REQUEST,
            json!({ "code": "invalid_credentials", "message": format!("Invalid credentials for '{email}'.") }),
        );
    };
    let verified = match super::users::accept(state, &user, invitation_token) {
        Ok(verified) => verified,
        Err(answer) => return answer,
    };
    if !user.email_verified && !verified {
        return verification_required(state, &user);
    }
    super::orgs::sign_in(state, &user.workos_id)
}

fn find_user(state: &State, email: &str) -> Option<crate::store::Profile> {
    state
        .users
        .iter()
        .find(|user| user.email.eq_ignore_ascii_case(email))
        .cloned()
}

/// `POST /user_management/magic_auth`: a code for a known email; `404` for an unknown one.
fn magic_auth(state: &mut State, body: Option<&Value>) -> (StatusCode, Value) {
    let email = body
        .and_then(|b| b.get("email"))
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_owned();
    let user = match find_user(state, &email) {
        Some(user) => user,
        // Sign-up: WorkOS creates the user with the code (live run).
        None => {
            let id = state.codes.id("user");
            let user = crate::testing::profile(id, email.trim().to_lowercase()).unverified();
            state.users.push(user.clone());
            user
        }
    };
    let code = state.codes.code();
    let id = state.codes.id("magic_auth");
    state
        .codes
        .magic
        .insert(email.to_lowercase(), Attempts::new(code.clone()));
    (
        StatusCode::CREATED,
        json!({
            "object": "magic_auth",
            "id": id,
            "user_id": user.workos_id,
            "email": user.email,
            "expires_at": EXPIRES_AT,
            "created_at": TIMESTAMP,
            "updated_at": TIMESTAMP,
            "code": code,
            // Radar's attempt, for the code's grant (C8).
            "radar_auth_attempt_id": format!("radar_auth_attempt_{id}"),
        }),
    )
}

/// `POST /user_management/users/{id}/email_verification/send`: a new code under a new
/// verification ID, which the answer doesn't name (`{user}` only). The old ID keeps its old code;
/// the user's pending tokens accept the new one, with a fresh count of wrong codes.
fn resend(state: &mut State, user_id: &str) -> (StatusCode, Value) {
    let Some(user) = state.users.iter().find(|u| u.workos_id == user_id).cloned() else {
        return not_found("User");
    };
    let code = state.codes.code();
    let id = state.codes.id("email_verification");
    state.codes.verifications.insert(
        id,
        Verification {
            user_id: user.workos_id.clone(),
            email: user.email.clone(),
            code,
        },
    );
    for pending in state
        .codes
        .pending
        .values_mut()
        .filter(|p| p.user_id == user_id)
    {
        pending.wrong = 0;
    }
    (StatusCode::OK, json!({ "user": user_json(&user) }))
}

/// WorkOS's answer for a code sent to `subject` (an email, or a challenge ID), with the live
/// run's messages.
pub(super) fn code_error(code: &str, subject: &str) -> (StatusCode, Value) {
    let message = match code {
        "one_time_code_too_many_attempts" => {
            format!("One-time code for '{subject}' has had too many failed attempts.")
        }
        "one_time_code_previously_used" => {
            format!("One-time code for '{subject}' was previously used.")
        }
        _ => "Invalid one-time code".to_owned(),
    };
    (
        StatusCode::BAD_REQUEST,
        json!({ "code": code, "message": message }),
    )
}

/// The magic-auth grant: the right code signs the user in, verifying an unverified one.
fn magic_grant(
    state: &mut State,
    email: &str,
    code: &str,
    invitation_token: &str,
) -> (StatusCode, Value) {
    let Some(user) = find_user(state, email) else {
        return (
            StatusCode::NOT_FOUND,
            json!({
                "code": "entity_not_found",
                "message": format!("User not found: '{email}'."),
                "entity_id": email,
            }),
        );
    };
    let Some(attempts) = state.codes.magic.get_mut(&email.to_lowercase()) else {
        return code_error("invalid_one_time_code", email);
    };
    if let Err(error) = attempts.check(code) {
        return code_error(error, email);
    }
    if let Err(answer) = super::users::accept(state, &user, invitation_token) {
        return answer;
    }
    // The emailed code proves the address: WorkOS verifies it, no verify step (live run).
    for stored in state
        .users
        .iter_mut()
        .filter(|u| u.workos_id == user.workos_id)
    {
        stored.email_verified = true;
    }
    state.grant(TokenBuilder::new(user.workos_id))
}

/// `403 email_verification_required`, as the C0 spike saw it: no `user`.
pub(super) fn verification_required(
    state: &mut State,
    user: &crate::store::Profile,
) -> (StatusCode, Value) {
    let code = state.codes.code();
    let verification_id = state.codes.id("email_verification");
    let token = state.codes.id("pending");
    state.codes.verifications.insert(
        verification_id.clone(),
        Verification {
            user_id: user.workos_id.clone(),
            email: user.email.clone(),
            code,
        },
    );
    state.codes.pending.insert(
        token.clone(),
        Pending {
            user_id: user.workos_id.clone(),
            wrong: 0,
            used: false,
        },
    );
    (
        StatusCode::FORBIDDEN,
        json!({
            "code": "email_verification_required",
            "message": "Email ownership must be verified before authentication.",
            "email": user.email,
            "pending_authentication_token": token,
            "email_verification_id": verification_id,
        }),
    )
}

impl FakeWorkos {
    /// Puts the user with `email` in the state WorkOS's `email_verification_required` leaves:
    /// a verification code is sent, and a pending token waits for it. Returns
    /// `(pending_authentication_token, email_verification_id)`.
    ///
    /// # Panics
    ///
    /// When no [`user`](Self::user) has `email`.
    pub fn pending_verification(&self, email: &str) -> (String, String) {
        let mut state = self.state();
        let user = find_user(&state, email)
            .unwrap_or_else(|| panic!("FakeWorkos has no user with the email {email:?}"));
        let (_, body) = verification_required(&mut state, &user);
        (
            body["pending_authentication_token"]
                .as_str()
                .unwrap_or_default()
                .to_owned(),
            body["email_verification_id"]
                .as_str()
                .unwrap_or_default()
                .to_owned(),
        )
    }
}

/// The email-verification grant: the pending token and the user's current code.
fn verification_grant(state: &mut State, token: &str, code: &str) -> (StatusCode, Value) {
    let Some(pending) = state.codes.pending.get_mut(token) else {
        return invalid_pending();
    };
    if pending.used {
        return invalid_pending();
    }
    // The user's newest code is the one that works.
    let Some((expected, email)) = state
        .codes
        .verifications
        .iter()
        .filter(|(_, v)| v.user_id == pending.user_id)
        .max_by_key(|(id, _)| id_number(id))
        .map(|(_, v)| (v.code.clone(), v.email.clone()))
    else {
        return invalid_pending();
    };
    if pending.wrong > WRONG_CODES_ALLOWED {
        return code_error("one_time_code_too_many_attempts", &email);
    }
    if code != expected {
        pending.wrong += 1;
        let error = if pending.wrong > WRONG_CODES_ALLOWED {
            "one_time_code_too_many_attempts"
        } else {
            "invalid_one_time_code"
        };
        return code_error(error, &email);
    }
    pending.used = true;
    let user_id = pending.user_id.clone();
    for user in state.users.iter_mut().filter(|u| u.workos_id == user_id) {
        user.email_verified = true;
    }
    // A queued continuation (MFA, say), else a membership (one an invitation just added) applies
    // as on any sign-in.
    super::orgs::verified(state, &user_id)
}

fn invalid_pending() -> (StatusCode, Value) {
    (
        StatusCode::BAD_REQUEST,
        json!({
            "code": "invalid_pending_authentication_token",
            "message": "The pending authentication token has expired or is invalid.",
        }),
    )
}
