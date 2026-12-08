//! TOTP at sign-in (§5.6 of `docs/design/custom-signin.md`): [`two_factor`] answers a
//! `two-factor` or `two-factor-enrol` pending sign-in with a code from the user's authenticator
//! app. `POST {prefix}/two-factor-challenge` is built on it.
//!
//! Both WorkOS objects the grant needs are created lazily, once per pending sign-in, and kept in
//! it:
//! - **the enrolment** (`mfa_enrollment`): a new TOTP factor, its QR code and secret, and the
//!   challenge WorkOS returns with it. [`props`](super::props) creates it on the step's first read,
//!   since the page must show the QR code before the visitor can type a code;
//! - **the challenge** (`mfa_challenge`): `challenge_factor` on the first factor, on the first code
//!   posted. A TOTP challenge shows nothing, so reading the page creates nothing.
//!
//! So reloading the page or posting a wrong code never creates a second factor or challenge.
//! The one exception is time: a challenge lasts 10 minutes and the pending sign-in 15, so a code
//! posted after its challenge expired (`one_time_code_expired`) gets one new challenge on the
//! same factor, which the sign-in then keeps (live run, `docs/research/live-signin.md`).

use std::future::{Future, IntoFuture};
use std::pin::Pin;

use laravel::http::Request;
use laravel::session::Session;
use workos::models::{ChallengeAuthenticationFactor, EnrollUserAuthenticationFactor};
use workos::resources::multi_factor_auth::{ChallengeFactorParams, CreateUserAuthFactorParams};
use workos::resources::user_management::AuthenticateWithTotpParams;

use super::continuation::{Factor, Step};
use super::error::{Action, SignInError};
use super::outcome::{self, Outcome};
use super::pending::{self, MAX_FAILURES, PendingState, TotpEnrolment};
use crate::client::Workos;
use crate::error::Error;

/// Answers a `two-factor` (WorkOS's `mfa_challenge`) or `two-factor-enrol` (`mfa_enrollment`)
/// pending sign-in with a TOTP code (`authenticate_with_totp`), from the app's own handler.
/// `POST {prefix}/two-factor-challenge` is built on it.
///
/// - Right code: signed in ([`Outcome::SignedIn`], to the `return_to` of the call that started
///   the sign-in, else the intended URL), or the next step ([`Outcome::Pending`]: an
///   organization).
/// - Wrong code: [`SignInError::InvalidCode`]. The third ends the sign-in (WorkOS locks after 3):
///   [`SignInError::TooManyAttempts`].
/// - Nothing pending on either step, or WorkOS no longer knows it:
///   [`SignInError::PendingExpired`].
///
/// The first code creates the challenge (`challenge_factor`), or, on an enrolment nobody has
/// shown yet, the factor and its challenge; later codes reuse it. If that challenge's 10 minutes
/// are over, the same code is tried once more on a new challenge, which replaces it.
pub fn two_factor(request: Request, code: impl Into<String>) -> TwoFactorSignIn {
    TwoFactorSignIn {
        request,
        code: code.into(),
    }
}

/// A TOTP code being checked; see [`two_factor`]. Await it for the [`Outcome`].
#[must_use = "await the sign-in to run it"]
pub struct TwoFactorSignIn {
    request: Request,
    code: String,
}

impl std::fmt::Debug for TwoFactorSignIn {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TwoFactorSignIn").finish_non_exhaustive()
    }
}

impl TwoFactorSignIn {
    async fn run(self) -> Result<Outcome, SignInError> {
        let Self { request, code } = self;
        let session = outcome::session_of(&request)?;
        let mut state = pending::load(&session)
            .filter(|state| is_two_factor(state.step))
            .ok_or(SignInError::PendingExpired)?;
        if state.failures >= MAX_FAILURES {
            pending::forget(&session);
            return Err(SignInError::TooManyAttempts);
        }
        let Some(token) = state.token.clone() else {
            pending::forget(&session);
            return Err(SignInError::PendingExpired);
        };
        let workos = laravel::resolve::<Workos>()
            .await
            .map_err(SignInError::Framework)?;
        let challenge_id = match state.challenge_id.clone() {
            Some(id) => id,
            None => {
                let id = challenge(&workos, &mut state).await?;
                // Kept before the grant: a throttle or an outage there must not cost a second
                // challenge on the next try.
                pending::store(&session, &state);
                id
            }
        };
        let mut result = grant(&workos, &request, &code, &token, challenge_id).await;
        if is_expired_challenge(&result) {
            // A challenge lasts 10 minutes and the pending sign-in 15 (live run): the code may be
            // right and only its challenge stale. A new challenge on the same factor, and the same
            // code once more; a wrong code then counts as usual.
            let id = challenge_first_factor(&workos, &mut state).await?;
            pending::store(&session, &state);
            result = grant(&workos, &request, &code, &token, id).await;
        }
        super::codes::answer(request, &session, state, result, Action::Code).await
    }
}

impl IntoFuture for TwoFactorSignIn {
    type Output = Result<Outcome, SignInError>;
    type IntoFuture = Pin<Box<dyn Future<Output = Self::Output> + Send>>;

    fn into_future(self) -> Self::IntoFuture {
        Box::pin(self.run())
    }
}

/// The TOTP grant for `code` on challenge `challenge_id`.
async fn grant(
    workos: &Workos,
    request: &Request,
    code: &str,
    token: &workos::SecretString,
    challenge_id: String,
) -> Result<workos::AuthenticateResponse, workos::Error> {
    let mut params = AuthenticateWithTotpParams::new(code.to_owned(), token.clone(), challenge_id);
    params.ip_address = Some(request.ip().to_string());
    params.user_agent = request.header("user-agent").map(str::to_owned);
    workos
        .client()
        .user_management()
        .authenticate_with_totp(params)
        .await
}

/// WorkOS's `one_time_code_expired` on the TOTP grant: the challenge's 10 minutes are over.
fn is_expired_challenge<T>(result: &Result<T, workos::Error>) -> bool {
    matches!(result, Err(workos::Error::Api(api)) if api.code.as_deref() == Some("one_time_code_expired"))
}

fn is_two_factor(step: Step) -> bool {
    matches!(step, Step::TwoFactor | Step::TwoFactorEnrol)
}

/// The challenge for `state`'s first code, which `state` then holds: the enrolment's own (created
/// now if no page read it yet), or a new `challenge_factor` on the first factor offered.
async fn challenge(workos: &Workos, state: &mut PendingState) -> Result<String, SignInError> {
    if state.step == Step::TwoFactorEnrol {
        enrol(workos, state).await?;
        state
            .challenge_id
            .clone()
            .ok_or_else(|| malformed("an enrolment without a challenge"))
    } else {
        challenge_first_factor(workos, state).await
    }
}

/// A new `challenge_factor` on `state`'s first factor (on an enrolment, the factor it enrolled),
/// kept in `state`.
async fn challenge_first_factor(
    workos: &Workos,
    state: &mut PendingState,
) -> Result<String, SignInError> {
    let factor = state
        .factors
        .first()
        .ok_or_else(|| malformed("an `mfa_challenge` without a factor"))?;
    let params = ChallengeFactorParams::new(ChallengeAuthenticationFactor { sms_template: None });
    let challenge = workos
        .client()
        .multi_factor_auth()
        .challenge_factor(&factor.id, params)
        .await
        .map_err(|error| SignInError::from_workos(error, Action::Send))?;
    state.challenge_id = Some(challenge.id.clone());
    Ok(challenge.id)
}

/// The enrolment of a `two-factor-enrol` pending sign-in, for [`props`](super::props): created
/// and kept in the session on the first read, then read back. `None` when the session no longer
/// holds this pending sign-in.
pub(crate) async fn enrolment_on_read(
    session: &Session,
    shown: &PendingState,
) -> Result<Option<TotpEnrolment>, SignInError> {
    // The session's copy: another request may have enrolled already.
    let Some(mut state) = pending::load(session).filter(|state| {
        state.step == Step::TwoFactorEnrol
            && state.token.as_ref().map(workos::SecretString::expose)
                == shown.token.as_ref().map(workos::SecretString::expose)
    }) else {
        return Ok(None);
    };
    if state.enrolment.is_none() {
        let workos = laravel::resolve::<Workos>()
            .await
            .map_err(SignInError::Framework)?;
        enrol(&workos, &mut state).await?;
        pending::store(session, &state);
    }
    Ok(state.enrolment)
}

/// Enrols a TOTP factor for `state`'s user (`create_user_auth_factor`, issuer `APP_NAME`, account
/// the email), and keeps its QR code, the factor and the challenge WorkOS returns with it.
async fn enrol(workos: &Workos, state: &mut PendingState) -> Result<(), SignInError> {
    let user_id = state
        .user_id
        .clone()
        .ok_or_else(|| malformed("an `mfa_enrollment` without a user"))?;
    let body = EnrollUserAuthenticationFactor {
        type_: "totp".to_owned(),
        totp_issuer: Some(laravel::config().app.name.clone()),
        totp_user: Some(state.email.clone()),
        totp_secret: None,
    };
    let enrolled = workos
        .client()
        .multi_factor_auth()
        .create_user_auth_factor(&user_id, CreateUserAuthFactorParams::new(body))
        .await
        .map_err(|error| SignInError::from_workos(error, Action::Send))?;
    let factor = enrolled.authentication_factor;
    let totp = factor
        .totp
        .ok_or_else(|| malformed("a TOTP enrolment without its QR code"))?;
    state.enrolment = Some(TotpEnrolment {
        qr_code: totp.qr_code.expose().to_owned(),
        secret: totp.secret.expose().to_owned(),
        uri: totp.uri.expose().to_owned(),
    });
    state.factors = vec![Factor {
        id: factor.id,
        kind: "totp".to_owned(),
    }];
    state.challenge_id = Some(enrolled.authentication_challenge.id);
    Ok(())
}

/// WorkOS answered with a shape this crate can't continue from: a server error.
fn malformed(what: &str) -> SignInError {
    SignInError::Server(Error::Sdk(format!(
        "laravel-rust-workos: WorkOS sent {what}"
    )))
}
