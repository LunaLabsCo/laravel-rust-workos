//! The pending sign-in: one per browser session, under the session key [`PENDING_KEY`].
//!
//! A continuation (§4 of `docs/design/custom-signin.md`) stores a [`PendingState`]; the step's
//! route resumes it; success pulls it before the login. It expires [`PENDING_TTL`] after it was
//! created: the framework has no per-value session expiry, so every read checks the age and
//! forgets an expired state. No session regenerate happens here (it would rotate the CSRF token
//! mid-flow); the final login regenerates, as the callback does.

use std::time::Duration;

use laravel::axum::extract::{FromRequestParts, OptionalFromRequestParts};
use laravel::axum::http::request::Parts;
use laravel::http::{IntoResponse, Redirect, Response};
use laravel::session::Session;
use serde::{Deserialize, Serialize};
use workos::SecretString;

use super::continuation::{Continuation, Factor, Organization, Step};
use super::invitation::Invitation;

/// The session key that holds the pending sign-in.
pub const PENDING_KEY: &str = "workos_pending";

/// How long a pending sign-in lasts: 15 minutes, the lifetime of WorkOS's verification codes and
/// reset tokens. The pending token itself still worked after 11 minutes (C0 spike:
/// `docs/research/spike-signin.md`), so a shorter limit would end sign-ins WorkOS still accepts.
pub const PENDING_TTL: Duration = Duration::from_secs(15 * 60);

/// Wrong codes before the pending state is forgotten. WorkOS itself refuses a pending sign-in
/// after 3 (C0 spike), so a higher count would only show its `one_time_code_too_many_attempts`.
pub(crate) const MAX_FAILURES: u8 = 3;

/// What a TOTP enrolment shows: the QR code, and the secret for typing it in. Its `Debug` hides
/// all three: each one gives away the secret.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct TotpEnrolment {
    /// A `data:image/png;base64,…` QR code.
    pub qr_code: String,
    /// The base32 secret.
    pub secret: String,
    /// The `otpauth://` URI.
    pub uri: String,
}

impl std::fmt::Debug for TotpEnrolment {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TotpEnrolment").finish_non_exhaustive()
    }
}

/// The stored pending sign-in. Never sent to the browser: [`PendingSignIn`] exposes only what a
/// page may show.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub(crate) struct PendingState {
    pub(crate) step: Step,
    /// `pending_authentication_token` (`None` for [`Step::MagicCode`]).
    pub(crate) token: Option<SecretString>,
    pub(crate) email: String,
    pub(crate) user_id: Option<String>,
    pub(crate) email_verification_id: Option<String>,
    #[serde(default)]
    pub(crate) factors: Vec<Factor>,
    /// The TOTP challenge, created lazily and once per pending state: by the first code, or with
    /// the enrolment.
    pub(crate) challenge_id: Option<String>,
    /// Only for [`Step::TwoFactorEnrol`].
    pub(crate) enrolment: Option<TotpEnrolment>,
    #[serde(default)]
    pub(crate) organizations: Vec<Organization>,
    pub(crate) radar_challenge_id: Option<String>,
    /// Threaded from `create_user` / `create_magic_auth` into the grant (Radar).
    pub(crate) radar_auth_attempt_id: Option<String>,
    /// Re-sent on every grant that takes it.
    pub(crate) invitation_token: Option<SecretString>,
    /// The invitation the token was checked against, for
    /// [`InvitationAccepted`](super::InvitationAccepted) once the sign-in finishes (C4).
    #[serde(default)]
    pub(crate) invitation: Option<Invitation>,
    /// Where a library caller wants the user once the step completes (same-origin).
    pub(crate) return_to: Option<String>,
    /// Unix seconds.
    pub(crate) created_at: u64,
    /// Wrong codes on this pending state; forgotten at [`MAX_FAILURES`].
    #[serde(default)]
    pub(crate) failures: u8,
}

impl PendingState {
    /// A pending state for `continuation`. `email` is the address the visitor typed, used when the
    /// body names none.
    pub(crate) fn from_continuation(continuation: Continuation, email: &str, now: u64) -> Self {
        Self {
            step: continuation.step,
            token: Some(continuation.token),
            email: continuation.email.unwrap_or_else(|| email.to_owned()),
            user_id: continuation.user_id,
            email_verification_id: continuation.email_verification_id,
            factors: continuation.factors,
            challenge_id: None,
            enrolment: None,
            organizations: continuation.organizations,
            radar_challenge_id: continuation.radar_challenge_id,
            radar_auth_attempt_id: None,
            invitation_token: None,
            invitation: None,
            return_to: None,
            created_at: now,
            failures: 0,
        }
    }

    /// A [`Step::MagicCode`] state: no pending token yet, only the email.
    pub(crate) fn magic_code(email: &str, now: u64) -> Self {
        Self {
            step: Step::MagicCode,
            token: None,
            email: email.to_owned(),
            user_id: None,
            email_verification_id: None,
            factors: Vec::new(),
            challenge_id: None,
            enrolment: None,
            organizations: Vec::new(),
            radar_challenge_id: None,
            radar_auth_attempt_id: None,
            invitation_token: None,
            invitation: None,
            return_to: None,
            created_at: now,
            failures: 0,
        }
    }

    /// Unix seconds when the state expires.
    pub(crate) fn expires_at(&self) -> u64 {
        self.created_at.saturating_add(PENDING_TTL.as_secs())
    }

    /// Whether the state has expired at `now` (unix seconds).
    pub(crate) fn is_expired(&self, now: u64) -> bool {
        now >= self.expires_at()
    }
}

/// The current unix time in seconds.
pub(crate) fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// The session's pending state, if any and not expired. An expired one is forgotten.
pub(crate) fn load(session: &Session) -> Option<PendingState> {
    load_at(session, now())
}

pub(crate) fn load_at(session: &Session, now: u64) -> Option<PendingState> {
    let Some(state) = session.get::<PendingState>(PENDING_KEY) else {
        // Also drops a value that no longer deserializes (an older crate's shape).
        if session.has(PENDING_KEY) {
            session.forget(PENDING_KEY);
        }
        return None;
    };
    if state.is_expired(now) {
        session.forget(PENDING_KEY);
        return None;
    }
    Some(state)
}

/// Stores `state`, replacing any pending sign-in: one per session.
pub(crate) fn store(session: &Session, state: &PendingState) {
    session.put(PENDING_KEY, state);
}

/// Removes and returns the pending state (on success, before the login).
pub(crate) fn take(session: &Session) -> Option<PendingState> {
    let state = load(session);
    session.forget(PENDING_KEY);
    state
}

/// Forgets the pending sign-in ("use another account", a new attempt, a dead token).
pub(crate) fn forget(session: &Session) {
    session.forget(PENDING_KEY);
}

/// The pending sign-in, for the app's sign-in pages: what step comes next and what it shows.
///
/// `Option<PendingSignIn>` is `None` when nothing is pending (or it expired). The required
/// extractor redirects to the login page instead. Pass it to [`props`](super::props) for the
/// page's props. The pending token never leaves the server.
///
/// ```ignore
/// async fn login_page(pending: Option<PendingSignIn>, request: Request) -> laravel::Result<Page> {
///     let props = laravel_workos::signin::props(&request, pending.as_ref()).await?;
///     inertia::render("Auth/Login", props)
/// }
/// ```
#[derive(Clone, Debug)]
pub struct PendingSignIn {
    state: PendingState,
}

impl PendingSignIn {
    pub(crate) fn new(state: PendingState) -> Self {
        Self { state }
    }

    /// The step the visitor is on.
    pub fn step(&self) -> Step {
        self.state.step
    }

    /// The email being signed in.
    pub fn email(&self) -> &str {
        &self.state.email
    }

    /// Unix seconds when the pending sign-in expires.
    pub fn expires_at(&self) -> u64 {
        self.state.expires_at()
    }

    /// The TOTP factors (step `two-factor`).
    pub fn factors(&self) -> &[Factor] {
        &self.state.factors
    }

    /// The organizations to choose from (step `organization`).
    pub fn organizations(&self) -> &[Organization] {
        &self.state.organizations
    }

    /// The QR code and secret to enrol (step `two-factor-enrol`), once created: the step's first
    /// [`props`](super::props) creates them, so read them from the props.
    pub fn totp(&self) -> Option<&TotpEnrolment> {
        self.state.enrolment.as_ref()
    }

    pub(crate) fn state(&self) -> &PendingState {
        &self.state
    }
}

fn from_parts(parts: &Parts) -> Option<PendingSignIn> {
    let session = parts.extensions.get::<Session>()?;
    load(session).map(PendingSignIn::new)
}

/// `Option<PendingSignIn>`: `None` when nothing is pending, it expired, or there is no session.
impl<S: Send + Sync> OptionalFromRequestParts<S> for PendingSignIn {
    type Rejection = std::convert::Infallible;

    async fn from_request_parts(
        parts: &mut Parts,
        _state: &S,
    ) -> Result<Option<Self>, Self::Rejection> {
        Ok(from_parts(parts))
    }
}

/// `PendingSignIn`: redirects to the login page
/// ([`Pages::login`](crate::config::Pages::login)) when nothing is pending.
impl<S: Send + Sync> FromRequestParts<S> for PendingSignIn {
    type Rejection = Response;

    async fn from_request_parts(parts: &mut Parts, _state: &S) -> Result<Self, Self::Rejection> {
        from_parts(parts).ok_or_else(|| {
            let config = crate::routes::config();
            Redirect::to(config.signin.pages.login()).into_response()
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn state(created_at: u64) -> PendingState {
        PendingState::magic_code("ada@example.com", created_at)
    }

    #[test]
    fn a_pending_state_expires_after_fifteen_minutes() {
        let s = state(1_000);
        assert_eq!(s.expires_at(), 1_900);
        assert!(!s.is_expired(1_899));
        assert!(s.is_expired(1_900));
    }

    #[test]
    fn the_stored_state_round_trips_and_keeps_the_token() {
        let mut s = state(1_000);
        s.step = Step::TwoFactor;
        s.token = Some("tok_secret".into());
        s.factors = vec![Factor {
            id: "auth_factor_1".into(),
            kind: "totp".into(),
        }];
        let json = serde_json::to_value(&s).unwrap();
        assert_eq!(json["token"], "tok_secret");
        assert_eq!(json["step"], "two-factor");
        let back: PendingState = serde_json::from_value(json).unwrap();
        // Debug never shows the token.
        assert!(!format!("{back:?}").contains("tok_secret"));
        assert_eq!(back.factors.len(), 1);
        assert_eq!(back.token.unwrap().expose(), "tok_secret");
    }
}
