//! The custom sign-in routes (`signin` feature, `docs/design/custom-signin.md` §3), and what they
//! share: how a grant's result answers (signed in, the next step, or a field error), the
//! pending-step guard, and the wrong-code limit.
//!
//! | Method | Path (default prefix) | Handler | Unit |
//! | --- | --- | --- | --- |
//! | POST | `/workos/login` | [`password_login`] (`WORKOS_SIGNIN_PASSWORD`, on by default) | C2 |
//! | DELETE | `/workos/pending` | [`forget_pending`] | C2 |
//! | POST | `/workos/register` | [`sign_up`] (`WORKOS_SIGNIN_REGISTER` or `WORKOS_SIGNIN_INVITATIONS`) | C4 |
//! | POST | `/workos/email/verify` | [`verify_email`] | C3 |
//! | POST | `/workos/email/verification-notification` | [`resend_verification`] | C3 |
//! | POST | `/workos/magic-code` | [`send_magic_code`] (`WORKOS_SIGNIN_MAGIC_CODE=true`) | C3 |
//! | POST | `/workos/magic-code/verify` | [`verify_magic_code`] (`WORKOS_SIGNIN_MAGIC_CODE=true`) | C3 |
//! | POST | `/workos/forgot-password` | [`send_reset_link`] (`WORKOS_SIGNIN_PASSWORD`, default on) | C5 |
//! | POST | `/workos/reset-password` | [`reset_password`] (`WORKOS_SIGNIN_PASSWORD`, default on; not guest-only) | C5 |
//! | POST | `/workos/organization` | [`select_organization`] | C7 |
//! | POST | `/workos/two-factor-challenge` | [`two_factor_challenge`] | C6 |
//! | POST | `/workos/radar-challenge` | [`radar_challenge`] | C8 |
//!
//! Every route sits in the `web` group (session, CSRF) behind `RedirectIfAuthenticated` (except
//! `/reset-password`, as a reset link may be opened signed in, and `DELETE /pending`, which only
//! forgets the pending sign-in), and the step routes answer each request the way the framework
//! answers a form:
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
use serde_json::json;

use crate::config::WorkosConfig;
use crate::signin::{AUTH_METHODS_FLASH, MAX_FAILURES, Outcome, PendingState, SignInError, Step};

/// Implements `ValidatesRequest` for a sign-in route's input: anyone may submit it, and its
/// checks are worded by the configured [`Messages`](crate::config::Messages) ([`checked`]).
///
/// The derive's `.message("…")` takes only literals and Laravel Rust 0.2 has no translator
/// (FW-17), so the checks are built at runtime instead of declared on the fields. Their fields
/// are `Option`s, so a missing or empty one (`null` after `ConvertEmptyStringsToNull`) reaches
/// these rules rather than failing to decode with the framework's English message; read them
/// with [`given`] and [`password`].
macro_rules! checked_input {
    ($input:ty { $($field:literal => [$($check:ident),+]),+ $(,)? }) => {
        impl laravel::validation::ValidatesRequest for $input {
            async fn authorize(_request: &laravel::http::Request) -> laravel::Result<bool> {
                Ok(true)
            }

            async fn rules(
                &self,
                _request: &laravel::http::Request,
                rules: laravel::validation::Rules,
            ) -> laravel::Result<laravel::validation::Rules> {
                use super::Check::*;
                Ok(super::checked(rules, &[$(($field, &[$($check),+])),+]))
            }
        }
    };
}

/// A check on a sign-in route's field ([`checked_input!`]).
#[derive(Clone, Copy, Debug)]
enum Check {
    /// `required`, worded by [`Messages::required`](crate::config::Messages::required).
    Required,
    /// `email`, worded by [`Messages::email`](crate::config::Messages::email).
    Email,
    /// `confirmed`, worded by [`Messages::confirmed`](crate::config::Messages::confirmed).
    Confirmed,
}

/// `rules` plus each field's `checks`, worded by the configured messages, with the fields named
/// by [`Messages::attributes`](crate::config::Messages::attributes).
fn checked(
    rules: laravel::validation::Rules,
    checks: &[(&str, &[Check])],
) -> laravel::validation::Rules {
    use laravel::validation::Rule;
    let messages = super::config().signin.messages;
    let mut rules = rules;
    for (field, field_checks) in checks {
        let field_rules: Vec<Rule> = field_checks
            .iter()
            .map(|check| match check {
                Check::Required => Rule::required().message(messages.required.clone()),
                Check::Email => Rule::email().message(messages.email.clone()),
                Check::Confirmed => Rule::confirmed().message(messages.confirmed.clone()),
            })
            .collect();
        rules = rules.field(*field, field_rules);
        if let Some(label) = messages.attributes.get(*field) {
            rules = rules.label(*field, label.clone());
        }
    }
    rules
}

/// A validated text field: `required` ran, so it's there.
fn given(field: Option<String>) -> String {
    field.unwrap_or_default()
}

/// A validated `password` field: `required` ran, so it's there.
fn password(password: Option<&laravel::hash::Password>) -> &str {
    password.map_or("", laravel::hash::Password::as_str)
}

mod callback;
mod magic;
mod organization;
mod password;
mod pending;
mod radar;
mod register;
mod reset;
mod two_factor;
mod verify;

pub(super) use self::callback::answer as callback_answer;
pub use self::magic::{send_magic_code, verify_magic_code};
pub use self::organization::select_organization;
pub use self::password::password_login;
pub use self::pending::forget_pending;
pub use self::radar::radar_challenge;
pub use self::register::sign_up;
pub use self::reset::{reset_password, send_reset_link};
pub use self::two_factor::two_factor_challenge;
pub use self::verify::{resend_verification, verify_email};

/// Registers the sign-in routes that are on, under [`WorkosConfig::signin_prefix`]. The caller
/// puts them in the `web` group.
pub(super) fn register(router: &mut laravel::routing::Router, config: &WorkosConfig) {
    if !config.signin.routes {
        return;
    }
    let magic_code = config.signin.magic_code;
    let password = config.signin.password;
    // Invitation sign-up works with sign-up off; the handler 404s a request without a token then.
    let register = config.signin.register || (password && config.signin.invitations);
    router
        .prefix(config.signin_prefix())
        .middleware(laravel::auth::RedirectIfAuthenticated)
        .group(|router| {
            if password {
                router.post("/login", password_login);
            }
            if register {
                router.post("/register", sign_up);
            }
            router.post("/email/verify", verify_email);
            router.post("/email/verification-notification", resend_verification);
            router.post("/organization", select_organization);
            router.post("/two-factor-challenge", two_factor_challenge);
            router.post("/radar-challenge", radar_challenge);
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
    // "Use another account" works signed in too: it only forgets the pending sign-in.
    router.prefix(config.signin_prefix()).group(|router| {
        router.delete("/pending", forget_pending);
    });
}

/// The request's session: the routes are in the `web` group.
fn session_of(request: &Request) -> laravel::Result<Session> {
    request.extension::<Session>().cloned().ok_or_else(|| {
        laravel::Error::msg(
            "the WorkOS sign-in routes need a session: register them in the `web` group",
        )
    })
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
    start_again_with(request.expects_json(), session, error)
}

/// [`start_again`], for a handler that gave its request to a library call.
fn start_again_with(
    json: bool,
    session: &Session,
    error: SignInError,
) -> laravel::Result<Response> {
    crate::signin::forget(session);
    if json {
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

/// What the visitor's client takes as an answer, read before a library call takes the request.
#[derive(Clone, Copy, Debug)]
struct Asks {
    /// The request expects JSON.
    json: bool,
    /// An Inertia visit: a redirect off the app is a `409` location.
    inertia: bool,
}

impl Asks {
    fn of(request: &Request) -> Self {
        Self {
            json: request.expects_json(),
            inertia: super::is_inertia(request),
        }
    }
}

/// The answer to a library call's [`Outcome`]: signed in or the next step; for an error that
/// ended the pending sign-in (the 3rd wrong code, a dead token, a Radar block), "start again" on
/// the login page;
/// `sso_required` and auth methods go [`elsewhere`] (restarting at `restart`); any other error is
/// its field error.
async fn answer(
    asks: Asks,
    session: &Session,
    result: Result<Outcome, SignInError>,
    restart: Restart,
) -> laravel::Result<Response> {
    let error = match result {
        Ok(outcome) => return Ok(outcome.into_response()),
        Err(error) => error,
    };
    if error.ends_pending() {
        return start_again_with(asks.json, session, error);
    }
    match elsewhere(asks, session, error, restart).await {
        Ok(answer) => answer,
        Err(error) => Err(error.into()),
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

impl From<&PendingState> for Restart {
    fn from(state: &PendingState) -> Self {
        Self {
            email: Some(state.email.clone()).filter(|email| !email.is_empty()),
            return_to: state.return_to.clone(),
        }
    }
}

/// The answer when WorkOS sends the sign-in elsewhere, or `Err` with any other error:
/// - `sso_required`: forgets the pending sign-in and starts a login through the first
///   connection WorkOS named;
/// - `organization_authentication_methods_required`: forgets the pending sign-in, and goes to the
///   login page with an `email` error and the allowed methods flashed.
async fn elsewhere(
    asks: Asks,
    session: &Session,
    error: SignInError,
    restart: Restart,
) -> Result<laravel::Result<Response>, SignInError> {
    match error {
        SignInError::SsoRequired { connection_ids } if !connection_ids.is_empty() => {
            crate::signin::forget(session);
            Ok(sso_login(asks, session, connection_ids, restart).await)
        }
        SignInError::AuthMethodsRequired { ref methods, .. } => {
            crate::signin::forget(session);
            let config = super::config();
            let input = error
                .invalid_input(&config.signin.messages)
                .unwrap_or_default();
            if asks.json {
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
    asks: Asks,
    session: &Session,
    connection_ids: Vec<String>,
    restart: Restart,
) -> laravel::Result<Response> {
    let config = super::config();
    let connection = connection_ids.into_iter().next().unwrap_or_default();
    let authorize = super::login::Authorize::connection(connection, restart.email);
    let url = super::login::start(session, &config, authorize, restart.return_to).await?;
    if asks.json {
        return Ok(Json(json!({ "next": "sso", "redirect": url })).into_response());
    }
    super::redirect(asks.inertia, &url)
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
