//! The custom sign-in routes (`signin` feature, `docs/design/custom-signin.md` §3), and what they
//! share: how a grant's result answers (signed in, the next step, or a field error), the
//! pending-step guard, and the wrong-code limit.
//!
//! | Method | Path (default prefix) | Handler | Unit |
//! | --- | --- | --- | --- |
//! | POST | `/workos/email/verify` | [`verify_email`] | C3 |
//! | POST | `/workos/email/verification-notification` | [`resend_verification`] | C3 |
//! | POST | `/workos/magic-code` | [`send_magic_code`] (`WORKOS_SIGNIN_MAGIC_CODE=true`) | C3 |
//! | POST | `/workos/magic-code/verify` | [`verify_magic_code`] (`WORKOS_SIGNIN_MAGIC_CODE=true`) | C3 |
//! | POST | `/workos/forgot-password` | [`send_reset_link`] (`WORKOS_SIGNIN_PASSWORD`, default on) | C5 |
//! | POST | `/workos/reset-password` | [`reset_password`] (`WORKOS_SIGNIN_PASSWORD`, default on; not guest-only) | C5 |
//! | POST | `/workos/organization` | [`select_organization`] | C7 |
//!
//! Every route sits in the `web` group (session, CSRF) behind `RedirectIfAuthenticated` (except
//! `/reset-password`: a reset link may be opened signed in), and the step routes answer each
//! request the way the framework answers a form:
//! - a plain form or an Inertia visit gets a redirect, with flashed `errors` on failure;
//! - a request that expects JSON gets `200 {"next": null, "redirect": …}` once signed in,
//!   `200 {"next": "<step>", …props}` for the next step, or `422 {message, errors}`.
//!
//! Two WorkOS answers send the visitor elsewhere instead ([`elsewhere`], C7), from any route and
//! from the callback:
//! - `sso_required`: a new login through the first connection WorkOS named (`409` location for
//!   Inertia; JSON `200 {"next": "sso", "redirect": url}`). The connection comes from WorkOS, so
//!   `GET {prefix}/login`'s allow-list doesn't apply;
//! - `organization_authentication_methods_required`: the login page with an `email` error and the
//!   allowed methods flashed for [`props`](crate::signin::props) (JSON
//!   `422 {message, errors, "next": "methods", auth_methods}`).

use laravel::http::{IntoResponse, Json, Redirect, Request, Response, StatusCode};
use laravel::rate_limit::{self, Limit};
use laravel::session::Session;
use laravel::validation::InvalidInput;
use serde_json::{Value, json};
use workos::AuthenticateResponse;

use crate::config::WorkosConfig;
use crate::signin::{
    AUTH_METHODS_FLASH, Action, Continuation, MAX_FAILURES, PendingSignIn, PendingState,
    SignInError, Step,
};

mod callback;
mod magic;
mod organization;
mod reset;
mod verify;

pub(super) use self::callback::answer as callback_answer;
pub use self::magic::{send_magic_code, verify_magic_code};
pub use self::organization::select_organization;
pub use self::reset::{reset_password, send_reset_link};
pub use self::verify::{resend_verification, verify_email};

/// Registers the sign-in routes that are on, under [`WorkosConfig::signin_prefix`]. The caller
/// puts them in the `web` group.
pub(super) fn register(router: &mut laravel::routing::Router, config: &WorkosConfig) {
    if !config.signin.routes {
        return;
    }
    let magic_code = config.signin.magic_code;
    let password = config.signin.password;
    router
        .prefix(config.signin_prefix())
        .middleware(laravel::auth::RedirectIfAuthenticated)
        .group(|router| {
            router.post("/email/verify", verify_email);
            router.post("/email/verification-notification", resend_verification);
            router.post("/organization", select_organization);
            if magic_code {
                router.post("/magic-code", send_magic_code);
                router.post("/magic-code/verify", verify_magic_code);
            }
            if password {
                router.post("/forgot-password", send_reset_link);
            }
        });
    if password {
        router.prefix(config.signin_prefix()).group(|router| {
            router.post("/reset-password", reset_password);
        });
    }
}

/// The request's session: the routes are in the `web` group.
fn session_of(request: &Request) -> laravel::Result<Session> {
    request.extension::<Session>().cloned().ok_or_else(|| {
        laravel::Error::msg(
            "the WorkOS sign-in routes need a session: register them in the `web` group",
        )
    })
}

/// What every WorkOS call from these routes passes for Radar: the visitor's IP (behind
/// `TRUSTED_PROXIES`) and user agent.
fn client(request: &Request) -> (Option<String>, Option<String>) {
    (
        Some(request.ip().to_string()),
        request.header("user-agent").map(str::to_owned),
    )
}

/// The pending sign-in on `step`, or the answer for a visitor who isn't there:
/// - nothing pending (or expired): back to the login page with "start again";
/// - another step: that step's page (`409 {"next": …}` for JSON);
/// - a state already at the wrong-code limit: forgotten, then "start again".
fn pending_on(
    request: &Request,
    session: &Session,
    step: Step,
) -> Result<PendingState, laravel::Result<Response>> {
    let Some(state) = crate::signin::load(session) else {
        return Err(start_again(request, session, SignInError::PendingExpired));
    };
    if state.step != step {
        if request.expects_json() {
            return Err(Ok(Response::new(Json(json!({
                "message": format!("The sign-in is on step `{}`.", state.step),
                "next": state.step,
            })))
            .with_status(StatusCode::CONFLICT)));
        }
        let config = super::config();
        return Err(Ok(
            Redirect::to(config.signin.pages.for_step(state.step)).into_response()
        ));
    }
    if state.failures >= MAX_FAILURES {
        return Err(start_again(request, session, SignInError::TooManyAttempts));
    }
    Ok(state)
}

/// Forgets the pending sign-in and answers `error` on the login page: a redirect there with the
/// error flashed (not back to the step's page, which has nothing left to show), or a `422`.
fn start_again(
    request: &Request,
    session: &Session,
    error: SignInError,
) -> laravel::Result<Response> {
    crate::signin::forget(session);
    if request.expects_json() {
        return Err(error.into());
    }
    let config = super::config();
    let Some(input) = error.invalid_input(&config.signin.messages) else {
        return Err(error.into());
    };
    Ok(Redirect::to(config.signin.pages.login())
        .with_errors(input)
        .into_response())
}

/// The answer to a grant's result on a step: signed in, the next step, or a field error. A wrong
/// code counts against `state` ([`code_failed`]).
async fn answer_grant(
    request: Request,
    session: &Session,
    state: PendingState,
    result: Result<AuthenticateResponse, workos::Error>,
    map: fn(SignInError) -> SignInError,
) -> laravel::Result<Response> {
    match result {
        Ok(response) => signed_in(request, session, response).await,
        Err(error) => match crate::signin::classify(error, Action::Code) {
            Ok(continuation) => {
                next_step(&request, session, Some(&state), continuation, &state.email).await
            }
            Err(error) => code_failed(&request, session, state, map(error)).await,
        },
    }
}

/// Signs the user in and sends them on: the pending state's `return_to` (a library caller's
/// page), else the intended URL, else `WORKOS_HOME`. The pending state is pulled first, as the
/// login regenerates the session.
async fn signed_in(
    request: Request,
    session: &Session,
    response: AuthenticateResponse,
) -> laravel::Result<Response> {
    let return_to = crate::signin::take(session).and_then(|state| state.return_to);
    let json = request.expects_json();
    super::complete::complete_sign_in(request, session, response).await?;
    // `Redirect::intended`, whose fallback is a route handler: ours is the `WORKOS_HOME` URL.
    let intended = session.pull::<String>(super::login::INTENDED_KEY);
    let to = return_to
        .or(intended)
        .unwrap_or_else(|| super::config().home);
    if json {
        return Ok(Json(json!({ "next": null, "redirect": to })).into_response());
    }
    Ok(Redirect::to(to).into_response())
}

/// Stores the continuation as the pending sign-in, keeping what the previous step carried
/// (`return_to`, the invitation, Radar's attempt), and answers with the step.
async fn next_step(
    request: &Request,
    session: &Session,
    previous: Option<&PendingState>,
    continuation: Continuation,
    email: &str,
) -> laravel::Result<Response> {
    let mut state = PendingState::from_continuation(continuation, email, crate::signin::now());
    if let Some(previous) = previous {
        state.return_to.clone_from(&previous.return_to);
        state
            .invitation_token
            .clone_from(&previous.invitation_token);
        state
            .radar_auth_attempt_id
            .clone_from(&previous.radar_auth_attempt_id);
    }
    crate::signin::store(session, &state);
    step_response(request, state, None).await
}

/// The answer that sends the visitor to `state`'s step: its page, with `status` flashed if any,
/// or `200 {"next": "<step>", …props}`.
async fn step_response(
    request: &Request,
    state: PendingState,
    status: Option<&str>,
) -> laravel::Result<Response> {
    if request.expects_json() {
        let pending = PendingSignIn::new(state);
        let props = crate::signin::props(request, Some(&pending)).await?;
        let mut body =
            serde_json::to_value(props).map_err(|error| laravel::Error::msg(error.to_string()))?;
        if let Value::Object(map) = &mut body {
            map.insert("next".to_owned(), json!(pending.step()));
            if let Some(status) = status {
                map.insert("status".to_owned(), json!(status));
            }
        }
        return Ok(Json(body).into_response());
    }
    let config = super::config();
    let mut redirect = Redirect::to(config.signin.pages.for_step(state.step));
    if let Some(status) = status {
        redirect = redirect.with("status", status);
    }
    Ok(redirect.into_response())
}

/// A failed step. A wrong code counts: the [`MAX_FAILURES`]th ends the sign-in, as WorkOS
/// itself refuses the pending token after 3 (C0 spike). WorkOS's own `too many attempts`, or a
/// dead pending token, ends it too. `sso_required` and auth methods go [`elsewhere`]. Anything
/// else is the error as it is.
async fn code_failed(
    request: &Request,
    session: &Session,
    mut state: PendingState,
    error: SignInError,
) -> laravel::Result<Response> {
    match error {
        SignInError::InvalidCode => {
            state.failures = state.failures.saturating_add(1);
            if state.failures >= MAX_FAILURES {
                return start_again(request, session, SignInError::TooManyAttempts);
            }
            crate::signin::store(session, &state);
            Err(SignInError::InvalidCode.into())
        }
        error if error.ends_pending() => start_again(request, session, error),
        error => {
            let restart = Restart {
                email: Some(state.email.clone()),
                return_to: state.return_to.clone(),
            };
            match elsewhere(request, session, error, restart).await {
                Ok(answer) => answer,
                Err(error) => Err(error.into()),
            }
        }
    }
}

/// Where [`elsewhere`] restarts a sign-in.
#[derive(Clone, Debug, Default)]
struct Restart {
    /// The email, as `login_hint` for an SSO login.
    email: Option<String>,
    /// Where the restarted sign-in lands (its `LoginState`'s previous URL).
    return_to: Option<String>,
}

/// The answer when WorkOS sends the sign-in elsewhere, or `Err` with any other error:
/// - `sso_required`: forgets the pending sign-in and starts a login through the first
///   connection WorkOS named;
/// - `organization_authentication_methods_required`: forgets the pending sign-in, and goes to the
///   login page with an `email` error and the allowed methods flashed.
async fn elsewhere(
    request: &Request,
    session: &Session,
    error: SignInError,
    restart: Restart,
) -> Result<laravel::Result<Response>, SignInError> {
    match error {
        SignInError::SsoRequired { connection_ids } if !connection_ids.is_empty() => {
            crate::signin::forget(session);
            Ok(sso_login(request, session, connection_ids, restart).await)
        }
        SignInError::AuthMethodsRequired { ref methods, .. } => {
            crate::signin::forget(session);
            let config = super::config();
            let input = error
                .invalid_input(&config.signin.messages)
                .unwrap_or_default();
            if request.expects_json() {
                let body = json!({
                    "message": input.to_string(),
                    "errors": input,
                    "next": "methods",
                    "auth_methods": methods,
                });
                return Ok(Ok(
                    Response::new(Json(body)).with_status(StatusCode::UNPROCESSABLE_ENTITY)
                ));
            }
            Ok(Ok(Redirect::to(config.signin.pages.login())
                .with(AUTH_METHODS_FLASH, methods)
                .with_errors(input)
                .into_response()))
        }
        error => Err(error),
    }
}

/// A new login through SSO connection `connection_ids[0]`.
async fn sso_login(
    request: &Request,
    session: &Session,
    connection_ids: Vec<String>,
    restart: Restart,
) -> laravel::Result<Response> {
    let config = super::config();
    let connection = connection_ids.into_iter().next().unwrap_or_default();
    let authorize = super::login::Authorize::connection(connection, restart.email);
    let url = super::login::start(session, &config, authorize, restart.return_to).await?;
    if request.expects_json() {
        return Ok(Json(json!({ "next": "sso", "redirect": url })).into_response());
    }
    super::redirect(super::is_inertia(request), &url)
}

/// One attempt at `key` under `limit`. Over the limit, a field error on `field` with the throttle
/// message (Breeze's `auth.throttle`), not the framework's `429` page.
async fn throttle(key: &str, limit: Limit, field: &str) -> laravel::Result<()> {
    match rate_limit::attempt(key, limit).await? {
        Ok(_) => Ok(()),
        Err(too_many) => {
            let seconds = too_many.retry_after().as_secs().max(1);
            let message = super::config().signin.messages.throttle(seconds);
            Err(InvalidInput::new().with(field, message).into())
        }
    }
}
