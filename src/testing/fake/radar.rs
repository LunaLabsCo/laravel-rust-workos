//! [`FakeWorkos`]'s Radar (C8): the email challenge that
//! [`Continue::Radar`](super::Continue::Radar) starts, and its grant
//! (`urn:workos:oauth:grant-type:radar-email-challenge:code`).
//!
//! **Modelled, not measured.** Radar for the API is a WorkOS preview, off on staging (C0 spike),
//! so these answers follow the reference, not a recorded exchange:
//! - `radar_email_challenge` is `403` (like its measured siblings), with the pending token, the
//!   `radar_challenge_id` and the `user`;
//! - the emailed code is [`next_code`](FakeWorkos::next_code), else `123456`, and
//!   [`last_radar_code`](FakeWorkos::last_radar_code) reads it;
//! - a wrong code is `400 invalid_one_time_code`, and after 3 the challenge is locked
//!   (`one_time_code_too_many_attempts`), as WorkOS does for its other emailed codes.
//!
//! A successful grant signs in as the others do, through the user's
//! [`organizations`](FakeWorkos::organizations).

use std::collections::HashMap;

use http::StatusCode;
use serde_json::{Value, json};

use super::signin::{Attempts, code_error};
use super::{FakeWorkos, State, not_found, orgs};

/// The fake's Radar challenges.
#[derive(Debug, Default)]
pub(super) struct Radar {
    /// Challenges by ID.
    challenges: HashMap<String, Challenge>,
    issued: u64,
}

#[derive(Debug)]
struct Challenge {
    /// The pending token it answers.
    token: String,
    /// Who it was emailed to (lowercased).
    email: String,
    attempts: Attempts,
}

impl FakeWorkos {
    /// The code of the last Radar email challenge sent to `email`: what the email held.
    pub fn last_radar_code(&self, email: &str) -> Option<String> {
        let state = self.state();
        let email = email.to_lowercase();
        state
            .radar
            .challenges
            .iter()
            .filter(|(_, challenge)| challenge.email == email)
            .max_by_key(|(id, _)| id.rsplit('_').next().and_then(|n| n.parse::<u64>().ok()))
            .map(|(_, challenge)| challenge.attempts.code.clone())
    }
}

/// Emails `email` a Radar code for pending token `token`; returns the challenge's ID.
pub(super) fn challenge(state: &mut State, token: &str, email: &str) -> String {
    let code = state.codes.code();
    state.radar.issued += 1;
    let id = format!("radar_challenge_fake_{}", state.radar.issued);
    state.radar.challenges.insert(
        id.clone(),
        Challenge {
            token: token.to_owned(),
            email: email.to_lowercase(),
            attempts: Attempts::new(code),
        },
    );
    id
}

/// The Radar email-challenge grant, or `None` for the other grants.
pub(super) fn authenticate(
    state: &mut State,
    grant: &str,
    body: Option<&Value>,
) -> Option<(StatusCode, Value)> {
    if grant != "urn:workos:oauth:grant-type:radar-email-challenge:code" {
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
    let Some(challenge) = state
        .radar
        .challenges
        .get_mut(&field("radar_challenge_id"))
        .filter(|challenge| challenge.token == token)
    else {
        return Some(not_found("Radar challenge"));
    };
    if let Err(code) = challenge.attempts.check(&field("code")) {
        return Some(code_error(code, &field("radar_challenge_id")));
    }
    orgs::use_pending(state, &token);
    Some(orgs::memberships(state, &user))
}

/// `403 policy_denied`: Radar blocked the attempt. The status is a guess (the docs give none).
pub(super) fn policy_denied() -> (StatusCode, Value) {
    (
        StatusCode::FORBIDDEN,
        json!({
            "code": "policy_denied",
            "message": "The authentication attempt was blocked by a Radar policy.",
            "radar_detection_id": "radar_detection_fake",
        }),
    )
}
