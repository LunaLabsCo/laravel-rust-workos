//! Radar's email challenge (§5.9 of `docs/design/custom-signin.md`, C8): [`radar_challenge`]
//! answers a `radar` pending sign-in with the code WorkOS emailed. `POST {prefix}/radar-challenge`
//! is built on it.
//!
//! Radar for the User Management API is a WorkOS preview, so this step is modelled on the
//! reference and tested against `FakeWorkos` only: the code's lifetime and WorkOS's wrong-code
//! limit aren't documented. The crate counts wrong codes like the other steps (3).

use std::future::{Future, IntoFuture};
use std::pin::Pin;

use laravel::http::Request;
use workos::resources::user_management::AuthenticateWithRadarEmailChallengeParams;

use super::continuation::Step;
use super::error::{Action, SignInError};
use super::outcome::{self, Outcome};
use super::pending::{self, MAX_FAILURES};
use crate::client::Workos;
use crate::error::Error;

/// Answers a `radar` pending sign-in (WorkOS's `radar_email_challenge`: Radar found the attempt
/// suspicious and emailed the user a code) with that code
/// (`authenticate_with_radar_email_challenge`), from the app's own handler.
/// `POST {prefix}/radar-challenge` is built on it.
///
/// - Right code: signed in ([`Outcome::SignedIn`], to the `return_to` of the call that started
///   the sign-in, else the intended URL), or the next step ([`Outcome::Pending`]).
/// - Wrong code: [`SignInError::InvalidCode`]. The third ends the sign-in:
///   [`SignInError::TooManyAttempts`].
/// - Nothing pending on this step, or WorkOS no longer knows it: [`SignInError::PendingExpired`].
/// - Radar blocks the attempt after all: [`SignInError::PolicyDenied`], which ends the sign-in.
///
/// WorkOS sends the email whatever `WORKOS_EMAILS` says, and offers no resend: a visitor without
/// the code starts again.
pub fn radar_challenge(request: Request, code: impl Into<String>) -> RadarSignIn {
    RadarSignIn {
        request,
        code: code.into(),
    }
}

/// A Radar code being checked; see [`radar_challenge`]. Await it for the [`Outcome`].
#[must_use = "await the sign-in to run it"]
pub struct RadarSignIn {
    request: Request,
    code: String,
}

impl std::fmt::Debug for RadarSignIn {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RadarSignIn").finish_non_exhaustive()
    }
}

impl RadarSignIn {
    async fn run(self) -> Result<Outcome, SignInError> {
        let Self { request, code } = self;
        let session = outcome::session_of(&request)?;
        let state = pending::load(&session)
            .filter(|state| state.step == Step::Radar)
            .ok_or(SignInError::PendingExpired)?;
        if state.failures >= MAX_FAILURES {
            pending::forget(&session);
            return Err(SignInError::TooManyAttempts);
        }
        let Some(token) = state.token.clone() else {
            pending::forget(&session);
            return Err(SignInError::PendingExpired);
        };
        let Some(challenge_id) = state.radar_challenge_id.clone() else {
            pending::forget(&session);
            return Err(SignInError::Server(Error::Sdk(
                "laravel-rust-workos: WorkOS sent a `radar_email_challenge` without its `radar_challenge_id`"
                    .to_owned(),
            )));
        };
        let workos = laravel::resolve::<Workos>()
            .await
            .map_err(SignInError::Framework)?;
        let mut params = AuthenticateWithRadarEmailChallengeParams::new(code, challenge_id, token);
        params.ip_address = Some(request.ip().to_string());
        params.user_agent = request.header("user-agent").map(str::to_owned);
        let result = workos
            .client()
            .user_management()
            .authenticate_with_radar_email_challenge(params)
            .await;
        super::codes::answer(request, &session, state, result, Action::Code).await
    }
}

impl IntoFuture for RadarSignIn {
    type Output = Result<Outcome, SignInError>;
    type IntoFuture = Pin<Box<dyn Future<Output = Self::Output> + Send>>;

    fn into_future(self) -> Self::IntoFuture {
        Box::pin(self.run())
    }
}
