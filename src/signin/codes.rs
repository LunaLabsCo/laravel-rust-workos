//! The one-time-code calls: [`verify_email`] and [`magic_code`] answer a pending step with a code,
//! and [`send_magic_code`] starts a magic-code sign-in (§5.3, §5.4 of
//! `docs/design/custom-signin.md`). The routes `POST {prefix}/email/verify`, `/magic-code` and
//! `/magic-code/verify` are built on them.

use std::future::{Future, IntoFuture};
use std::pin::Pin;

use laravel::http::Request;
use laravel::session::Session;
use workos::models::CreateMagicCodeAndReturn;
use workos::resources::user_management::{
    AuthenticateWithEmailVerificationParams, AuthenticateWithMagicAuthParams, CreateMagicAuthParams,
};
use workos::{AuthenticateResponse, SecretString};

use super::continuation::Step;
use super::error::{Action, SignInError, classify};
use super::events::MagicCodeCreated;
use super::outcome::{self, Outcome};
use super::pending::{self, MAX_FAILURES, PendingState};
use crate::client::Workos;
use crate::config::Emails;
use crate::error::Error;

/// Answers a `verify-email` pending sign-in with the code WorkOS emailed
/// (`authenticate_with_email_verification`), from the app's own handler.
/// `POST {prefix}/email/verify` is built on it.
///
/// - Right code: signed in ([`Outcome::SignedIn`], to the `return_to` of the call that started
///   the sign-in, else the intended URL), or the next step ([`Outcome::Pending`]: TOTP, an
///   organization).
/// - Wrong or expired code: [`SignInError::InvalidCode`]. The third (as WorkOS
///   locks after 3) ends the sign-in: [`SignInError::TooManyAttempts`].
/// - Nothing pending on this step, or WorkOS no longer knows it: [`SignInError::PendingExpired`].
///
/// An error that [`ends_pending`](SignInError::ends_pending) has already forgotten the pending
/// sign-in: send the visitor back to the login page.
pub fn verify_email(request: Request, code: impl Into<String>) -> CodeSignIn {
    CodeSignIn {
        request,
        code: code.into(),
        step: Step::VerifyEmail,
    }
}

/// Answers a `magic-code` pending sign-in ([`send_magic_code`]) with the emailed code
/// (`authenticate_with_magic_auth`), for the email the pending sign-in holds. Answers like
/// [`verify_email`]; an email WorkOS doesn't know reads as a wrong code, so the step never tells
/// accounts apart. `POST {prefix}/magic-code/verify` is built on it.
pub fn magic_code(request: Request, code: impl Into<String>) -> CodeSignIn {
    CodeSignIn {
        request,
        code: code.into(),
        step: Step::MagicCode,
    }
}

/// A code step in progress; see [`verify_email`] and [`magic_code`]. Await it for the
/// [`Outcome`].
#[must_use = "await the sign-in to run it"]
pub struct CodeSignIn {
    request: Request,
    code: String,
    step: Step,
}

impl std::fmt::Debug for CodeSignIn {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CodeSignIn")
            .field("step", &self.step)
            .finish_non_exhaustive()
    }
}

impl CodeSignIn {
    async fn run(self) -> Result<Outcome, SignInError> {
        let Self {
            request,
            code,
            step,
        } = self;
        let session = outcome::session_of(&request)?;
        let state = pending::load(&session)
            .filter(|state| state.step == step)
            .ok_or(SignInError::PendingExpired)?;
        if state.failures >= MAX_FAILURES {
            pending::forget(&session);
            return Err(SignInError::TooManyAttempts);
        }
        let ip_address = Some(request.ip().to_string());
        let user_agent = request.header("user-agent").map(str::to_owned);
        let workos = laravel::resolve::<Workos>()
            .await
            .map_err(SignInError::Framework)?;
        let users = workos.client().user_management();
        let result = match step {
            Step::MagicCode => {
                let mut params = AuthenticateWithMagicAuthParams::new(code, state.email.clone());
                params.invitation_token.clone_from(&state.invitation_token);
                params
                    .radar_auth_attempt_id
                    .clone_from(&state.radar_auth_attempt_id);
                (params.ip_address, params.user_agent) = (ip_address, user_agent);
                users.authenticate_with_magic_auth(params).await
            }
            _ => {
                let Some(token) = state.token.clone() else {
                    pending::forget(&session);
                    return Err(SignInError::PendingExpired);
                };
                let mut params = AuthenticateWithEmailVerificationParams::new(code, token);
                (params.ip_address, params.user_agent) = (ip_address, user_agent);
                users.authenticate_with_email_verification(params).await
            }
        };
        answer(request, &session, state, result, Action::Code).await
    }
}

impl IntoFuture for CodeSignIn {
    type Output = Result<Outcome, SignInError>;
    type IntoFuture = Pin<Box<dyn Future<Output = Self::Output> + Send>>;

    fn into_future(self) -> Self::IntoFuture {
        Box::pin(self.run())
    }
}

/// A grant's result on `state`'s step: signed in, the next step, or the error. A wrong code
/// counts; the third, WorkOS's own lock, or a dead pending token forgets the state.
pub(super) async fn answer(
    request: Request,
    session: &Session,
    mut state: PendingState,
    result: Result<AuthenticateResponse, workos::Error>,
    action: Action,
) -> Result<Outcome, SignInError> {
    let error = match result {
        Ok(response) => {
            let return_to = state.return_to.take();
            return outcome::finish(request, session, response, return_to)
                .await
                .map(Outcome::SignedIn);
        }
        Err(error) => error,
    };
    let error = match classify(error, action) {
        Ok(continuation) => {
            let email = state.email.clone();
            return outcome::pend(&request, session, continuation, &email, Some(&state), None)
                .await
                .map(Outcome::Pending);
        }
        Err(error) => error,
    };
    // An email WorkOS doesn't know reads as a wrong code on the magic step, not as "these
    // credentials do not match": the step mustn't tell accounts apart.
    let error = match error {
        SignInError::InvalidCredentials | SignInError::Server(Error::Api { status: 404, .. })
            if state.step == Step::MagicCode =>
        {
            SignInError::InvalidCode
        }
        error => error,
    };
    match error {
        SignInError::InvalidCode => {
            state.failures = state.failures.saturating_add(1);
            if state.failures >= MAX_FAILURES {
                pending::forget(session);
                return Err(SignInError::TooManyAttempts);
            }
            pending::store(session, &state);
            Err(SignInError::InvalidCode)
        }
        error if error.ends_pending() => {
            pending::forget(session);
            Err(error)
        }
        error => Err(error),
    }
}

/// Asks WorkOS to email `email` a code (`create_magic_auth`) and leaves a `magic-code` pending
/// sign-in for [`magic_code`], from the app's own handler. `POST {prefix}/magic-code` is built
/// on it.
///
/// **It never tells whether the email has an account.** WorkOS refusing the email (an unknown
/// one, with sign-up off; a disabled method) answers exactly like a sent code, and the refusal is
/// logged. Only WorkOS's throttle and an outage are errors.
///
/// **For an unknown email it signs up:** while the dashboard allows sign-up, WorkOS creates the
/// user (unverified) as it creates the code, so every address typed here becomes a WorkOS user,
/// whether or not the code is ever entered. With `WORKOS_EMAILS=app`, it
/// dispatches [`MagicCodeCreated`] for the app's mailer.
///
/// The answer is always [`Outcome::Pending`] on step `magic-code`, with the `status` "We sent a
/// code to your email." ([`Messages::code_sent`](crate::config::Messages::code_sent)).
///
/// **Throttling is the caller's job**; the route allows one a minute per email and six per IP.
pub fn send_magic_code(request: Request, email: impl Into<String>) -> MagicCodeRequest {
    MagicCodeRequest {
        request,
        email: email.into(),
        invitation_token: None,
        signals_id: None,
        return_to: None,
    }
}

/// A magic code being sent; see [`send_magic_code`]. Await it for the [`Outcome`].
#[must_use = "await the call to run it"]
pub struct MagicCodeRequest {
    request: Request,
    email: String,
    invitation_token: Option<SecretString>,
    signals_id: Option<String>,
    return_to: Option<String>,
}

impl std::fmt::Debug for MagicCodeRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MagicCodeRequest")
            .field("email", &self.email)
            .field("return_to", &self.return_to)
            .finish_non_exhaustive()
    }
}

impl MagicCodeRequest {
    /// A WorkOS invitation to accept when the code signs in. It is checked first (pending, and for
    /// this email): a bad one is [`SignInError::InvalidInvitation`] or
    /// [`SignInError::InvitationEmailMismatch`], not "sent".
    pub fn invitation_token(mut self, token: impl Into<String>) -> Self {
        self.invitation_token = Some(SecretString::from(token.into()));
        self
    }

    /// The `signals_id` from Radar's browser package (`@workos-inc/radar`), sent with
    /// `create_magic_auth`. The code's grant takes none: it carries Radar's attempt from the
    /// send instead. A blank one is left out.
    pub fn signals_id(mut self, signals_id: impl Into<String>) -> Self {
        self.signals_id = Some(signals_id.into()).filter(|id| !id.trim().is_empty());
        self
    }

    /// Where the user lands once the code signs them in, instead of the intended URL. A path, or
    /// a URL on this app's origin; another origin is a server error.
    pub fn return_to(mut self, url: impl Into<String>) -> Self {
        self.return_to = Some(url.into());
        self
    }

    async fn run(self) -> Result<Outcome, SignInError> {
        let Self {
            request,
            email,
            invitation_token,
            signals_id,
            return_to,
        } = self;
        let session = outcome::session_of(&request)?;
        let return_to = outcome::check_return_to(&request, return_to)?;
        let config = crate::routes::config();
        let email = email.trim().to_lowercase();
        let workos = laravel::resolve::<Workos>()
            .await
            .map_err(SignInError::Framework)?;
        // An invitation is checked before WorkOS sends anything (C4).
        let invitation = match &invitation_token {
            Some(token) => Some(super::invitation::check(&workos, token.expose(), &email).await?),
            None => None,
        };

        let body = CreateMagicCodeAndReturn {
            email: email.clone(),
            invitation_token: invitation_token.clone(),
            ip_address: Some(request.ip().to_string()),
            user_agent: request.header("user-agent").map(str::to_owned),
            radar_auth_attempt_id: None,
            signals_id,
            locale: config.signin.locale.as_deref().and_then(|l| l.parse().ok()),
        };
        let created = workos
            .client()
            .user_management()
            .create_magic_auth(CreateMagicAuthParams::new(body))
            .await;

        let mut state = PendingState::magic_code(&email, pending::now());
        state.invitation_token = invitation_token;
        state.invitation = invitation;
        state.return_to = return_to;
        match created {
            Ok(magic) => {
                state.radar_auth_attempt_id = magic.radar_auth_attempt_id;
                if config.signin.emails == Emails::App {
                    laravel::event::dispatch(MagicCodeCreated {
                        email: magic.email,
                        code: magic.code.expose().to_owned(),
                        expires_at: magic.expires_at,
                        workos_id: magic.user_id,
                    })
                    .await
                    .map_err(SignInError::Framework)?;
                }
            }
            Err(error) => {
                let error = SignInError::from_workos(error, Action::Send);
                if !is_refusal(&error) {
                    // What the visitor may see: a throttle, and an outage on either side.
                    return Err(error);
                }
                tracing::warn!(
                    %error,
                    "laravel-rust-workos: WorkOS refused to create a magic code; answering \"sent\" anyway"
                );
            }
        }
        pending::store(&session, &state);
        outcome::next(&request, state, Some(&config.signin.messages.code_sent))
            .await
            .map(Outcome::Pending)
    }
}

impl IntoFuture for MagicCodeRequest {
    type Output = Result<Outcome, SignInError>;
    type IntoFuture = Pin<Box<dyn Future<Output = Self::Output> + Send>>;

    fn into_future(self) -> Self::IntoFuture {
        Box::pin(self.run())
    }
}

/// Whether WorkOS refused this email (an unknown one, a disabled method, an address it rejects),
/// which the visitor must not learn, rather than a throttle, an outage, or our bad API key. A
/// Radar block (`policy_denied`) is a refusal too (C8): a rule that fires only for existing
/// accounts would otherwise tell them apart.
fn is_refusal(error: &SignInError) -> bool {
    match error {
        SignInError::RateLimited { .. } => false,
        SignInError::Server(Error::Api { status, .. }) => {
            (400..500).contains(status) && *status != 401 && *status != 429
        }
        SignInError::Server(_) | SignInError::Framework(_) => false,
        _ => true,
    }
}
