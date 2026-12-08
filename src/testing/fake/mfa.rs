//! [`FakeWorkos`]'s TOTP (C6): enrolling a factor, challenging it, and the TOTP grant that answers
//! `mfa_challenge` and `mfa_enrollment` ([`Continue::TwoFactor`](super::Continue::TwoFactor) and
//! [`Continue::TwoFactorEnrol`](super::Continue::TwoFactorEnrol)).
//!
//! **Measured** on staging in the live run (`docs/research/live-signin.md`):
//! - the enrolment returns the factor (QR code, secret, URI) and a challenge, and the TOTP grant
//!   accepts that challenge; `challenge_factor` works on the new factor too;
//! - a wrong code is `400 invalid_one_time_code`, and the 4th wrong code on a **challenge** locks
//!   it (`one_time_code_too_many_attempts`, the right code failing after): a new challenge on the
//!   same pending token starts over;
//! - a challenge lasts 10 minutes, then answers `400 one_time_code_expired`
//!   ([`FakeWorkos::expire_totp_challenges`]).
//!
//! The right code is always [`DEFAULT_CODE`] (`123456`): the fake has no clock to run TOTP on.
//!
//! A successful grant signs in as the others do, through the user's
//! [`organizations`](FakeWorkos::organizations).

use std::collections::HashMap;

use http::StatusCode;
use serde_json::{Value, json};

use super::signin::DEFAULT_CODE;
use super::{FakeWorkos, State, TIMESTAMP, not_found, orgs};

/// The factor [`Continue::TwoFactor`](super::Continue::TwoFactor) names.
const CONTINUE_FACTOR: &str = "auth_factor_fake";

/// Wrong codes allowed before WorkOS locks the challenge.
const WRONG_CODES_ALLOWED: u8 = 3;

/// The base32 secret of every factor the fake enrols.
const SECRET: &str = "JBSWY3DPEHPK3PXP";

/// The fake's TOTP state.
#[derive(Debug, Default)]
pub(super) struct Mfa {
    /// Enrolled factors: (factor ID, user ID).
    factors: Vec<(String, String)>,
    /// Challenges by ID.
    challenges: HashMap<String, Challenge>,
    issued: u64,
}

/// A challenge: its factor, its wrong codes, and whether its 10 minutes are over.
#[derive(Debug)]
struct Challenge {
    factor: String,
    wrong: u8,
    expired: bool,
}

impl Mfa {
    fn id(&mut self, prefix: &str) -> String {
        self.issued += 1;
        format!("{prefix}_fake_{}", self.issued)
    }

    fn factor_exists(&self, factor: &str) -> bool {
        factor == CONTINUE_FACTOR || self.factors.iter().any(|(id, _)| id == factor)
    }

    /// Whether `factor` is one `user` may answer with.
    fn owns(&self, user: &str, factor: &str) -> bool {
        factor == CONTINUE_FACTOR || self.factors.iter().any(|(id, u)| id == factor && u == user)
    }
}

impl FakeWorkos {
    /// The TOTP factors enrolled for user `workos_id`
    /// (`POST /user_management/users/{id}/auth_factors`), oldest first.
    pub fn totp_factors(&self, workos_id: &str) -> Vec<String> {
        self.state()
            .mfa
            .factors
            .iter()
            .filter(|(_, user)| user == workos_id)
            .map(|(id, _)| id.clone())
            .collect()
    }

    /// Ends every TOTP challenge issued so far, as if 10 minutes had passed: the TOTP grant then
    /// answers `400 one_time_code_expired` for them. Challenges created later are fresh.
    pub fn expire_totp_challenges(&self) {
        for challenge in self.state().mfa.challenges.values_mut() {
            challenge.expired = true;
        }
    }
}

/// The routes this module serves, or `None`.
pub(super) fn route(
    state: &mut State,
    method: &http::Method,
    segments: &[&str],
    body: Option<&Value>,
) -> Option<(StatusCode, Value)> {
    Some(match (method, segments) {
        (&http::Method::POST, ["user_management", "users", user, "auth_factors"]) => {
            enrol(state, user, body)
        }
        (&http::Method::POST, ["auth", "factors", factor, "challenge"]) => {
            if !state.mfa.factor_exists(factor) {
                return Some(not_found("Authentication factor"));
            }
            (StatusCode::CREATED, challenge(state, factor))
        }
        _ => return None,
    })
}

/// `POST /user_management/users/{id}/auth_factors`: a TOTP factor and its first challenge.
fn enrol(state: &mut State, user: &str, body: Option<&Value>) -> (StatusCode, Value) {
    let Some(profile) = state.users.iter().find(|u| u.workos_id == user).cloned() else {
        return not_found("User");
    };
    let field = |key: &str| body.and_then(|b| b.get(key)).and_then(Value::as_str);
    if field("type") != Some("totp") {
        return (
            StatusCode::UNPROCESSABLE_ENTITY,
            json!({ "code": "invalid_request_parameters", "message": "FakeWorkos enrols TOTP factors only." }),
        );
    }
    let issuer = field("totp_issuer").unwrap_or("WorkOS").to_owned();
    let account = field("totp_user").unwrap_or(&profile.email).to_owned();
    let factor = state.mfa.id("auth_factor");
    state.mfa.factors.push((factor.clone(), user.to_owned()));
    let challenge = challenge(state, &factor);
    (
        StatusCode::CREATED,
        json!({
            "authentication_factor": {
                "object": "authentication_factor",
                "id": factor,
                "type": "totp",
                "user_id": user,
                "totp": {
                    "issuer": issuer,
                    "user": account,
                    "secret": SECRET,
                    "qr_code": "data:image/png;base64,RkFLRS1RUg==",
                    "uri": format!("otpauth://totp/{issuer}:{account}?secret={SECRET}&issuer={issuer}"),
                },
                "created_at": TIMESTAMP,
                "updated_at": TIMESTAMP,
            },
            "authentication_challenge": challenge,
        }),
    )
}

/// A new challenge on `factor`, for 10 minutes, with no `code`.
fn challenge(state: &mut State, factor: &str) -> Value {
    let id = state.mfa.id("auth_challenge");
    state.mfa.challenges.insert(
        id.clone(),
        Challenge {
            factor: factor.to_owned(),
            wrong: 0,
            expired: false,
        },
    );
    json!({
        "object": "authentication_challenge",
        "id": id,
        "authentication_factor_id": factor,
        "expires_at": "2026-01-01T00:10:00.000Z",
        "created_at": TIMESTAMP,
        "updated_at": TIMESTAMP,
    })
}

/// The TOTP grant (`urn:workos:oauth:grant-type:mfa-totp`), or `None` for the other grants.
pub(super) fn authenticate(
    state: &mut State,
    grant: &str,
    body: Option<&Value>,
) -> Option<(StatusCode, Value)> {
    if grant != "urn:workos:oauth:grant-type:mfa-totp" {
        return None;
    }
    let field = |key: &str| {
        body.and_then(|b| b.get(key))
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned()
    };
    let token = field("pending_authentication_token");
    let Some(user) = orgs::pending_user(state, &token) else {
        return Some(orgs::pending_expired());
    };
    let id = field("authentication_challenge_id");
    let owned = state
        .mfa
        .challenges
        .get(&id)
        .is_some_and(|challenge| state.mfa.owns(&user, &challenge.factor));
    if !owned {
        return Some(not_found("Authentication challenge"));
    }
    let challenge = state.mfa.challenges.get_mut(&id).expect("checked above");
    if challenge.wrong > WRONG_CODES_ALLOWED {
        return Some(code_error("one_time_code_too_many_attempts", &id));
    }
    if challenge.expired {
        return Some(code_error("one_time_code_expired", &id));
    }
    if field("code") != DEFAULT_CODE {
        challenge.wrong += 1;
        let code = if challenge.wrong > WRONG_CODES_ALLOWED {
            "one_time_code_too_many_attempts"
        } else {
            "invalid_one_time_code"
        };
        return Some(code_error(code, &id));
    }
    orgs::use_pending(state, &token);
    Some(orgs::memberships(state, &user))
}

/// WorkOS's answer for a code on challenge `id` (the live run's messages).
fn code_error(code: &str, id: &str) -> (StatusCode, Value) {
    let message = match code {
        "one_time_code_too_many_attempts" => {
            format!("One-time code for '{id}' has had too many failed attempts.")
        }
        "one_time_code_expired" => format!("One-time code for '{id}' has expired."),
        _ => "Invalid one-time code".to_owned(),
    };
    (
        StatusCode::BAD_REQUEST,
        json!({ "code": code, "message": message }),
    )
}
