//! [`FakeWorkos`]'s TOTP (C6): enrolling a factor, challenging it, and the TOTP grant that answers
//! `mfa_challenge` and `mfa_enrollment` ([`Continue::TwoFactor`](super::Continue::TwoFactor) and
//! [`Continue::TwoFactorEnrol`](super::Continue::TwoFactorEnrol)).
//!
//! **Modelled, not measured.** MFA was off on staging (C0 spike, `docs/research/spike-signin.md`),
//! so these answers follow the reference, not a recorded exchange:
//! - the enrolment returns the factor (QR code, secret, URI) and a challenge, and the TOTP grant
//!   accepts that challenge;
//! - a wrong code is `400 invalid_one_time_code`, and after 3 the pending sign-in is locked
//!   (`one_time_code_too_many_attempts`), as WorkOS does for its emailed codes;
//! - the right code is always [`DEFAULT_CODE`] (`123456`): the fake has no clock to run TOTP on.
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

/// Wrong codes allowed before WorkOS locks the pending sign-in.
const WRONG_CODES_ALLOWED: u8 = 3;

/// The base32 secret of every factor the fake enrols.
const SECRET: &str = "JBSWY3DPEHPK3PXP";

/// The fake's TOTP state.
#[derive(Debug, Default)]
pub(super) struct Mfa {
    /// Enrolled factors: (factor ID, user ID).
    factors: Vec<(String, String)>,
    /// Challenges by ID, to their factor.
    challenges: HashMap<String, String>,
    /// Wrong codes per pending token.
    wrong: HashMap<String, u8>,
    issued: u64,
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

/// A new challenge on `factor`: no `expires_at` (TOTP) and no `code`.
fn challenge(state: &mut State, factor: &str) -> Value {
    let id = state.mfa.id("auth_challenge");
    state.mfa.challenges.insert(id.clone(), factor.to_owned());
    json!({
        "object": "authentication_challenge",
        "id": id,
        "authentication_factor_id": factor,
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
    let wrong = state.mfa.wrong.entry(token.clone()).or_default();
    if *wrong > WRONG_CODES_ALLOWED {
        return Some(code_error("one_time_code_too_many_attempts"));
    }
    let owned = state
        .mfa
        .challenges
        .get(&field("authentication_challenge_id"))
        .is_some_and(|factor| state.mfa.owns(&user, factor));
    if !owned {
        return Some(not_found("Authentication challenge"));
    }
    if field("code") != DEFAULT_CODE {
        let wrong = state.mfa.wrong.entry(token).or_default();
        *wrong += 1;
        return Some(code_error(if *wrong > WRONG_CODES_ALLOWED {
            "one_time_code_too_many_attempts"
        } else {
            "invalid_one_time_code"
        }));
    }
    orgs::use_pending(state, &token);
    Some(orgs::memberships(state, &user))
}

fn code_error(code: &str) -> (StatusCode, Value) {
    let message = if code == "one_time_code_too_many_attempts" {
        "Too many attempts."
    } else {
        "Invalid one-time code."
    };
    (
        StatusCode::BAD_REQUEST,
        json!({ "code": code, "message": message }),
    )
}
