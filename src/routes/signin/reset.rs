//! Password reset (§5.7): `POST {prefix}/forgot-password` and `POST {prefix}/reset-password`,
//! built from [`signin::send_reset_link`] and [`signin::reset_password`]. Fortify's paths and
//! fields; the app owns both pages. On with `WORKOS_SIGNIN_PASSWORD` (the default).
//!
//! Neither signs anyone in, so they answer with a status, not a step: a redirect with `status`
//! flashed, or Fortify's `200 {"message": status}` for JSON. The throttle lives in
//! [`signin::send_reset_link`], so an app's own handler that calls it is throttled too.

use laravel::hash::Password;
use laravel::http::{IntoResponse, Json, Redirect, Request, Response};
use laravel::validation::ValidRequest;

use crate::signin;

/// The forgot-password form.
#[laravel::input]
pub struct ForgotPassword {
    #[transform(lowercase)]
    email: Option<String>,
}

checked_input!(ForgotPassword { "email" => [Required, Email] });

/// The reset form. The link's `token` travels in a hidden field. An `email` field may be posted
/// too (Fortify's form has one); WorkOS doesn't need it, and a bad token's error goes on it.
#[laravel::input]
pub struct ResetPassword {
    token: Option<String>,
    password: Option<Password>,
}

checked_input!(ResetPassword {
    "token" => [Required],
    "password" => [Required, Confirmed],
});

/// `POST {prefix}/forgot-password {email}`: asks WorkOS for a reset link
/// ([`signin::send_reset_link`]), then answers `status = "We have emailed your password reset
/// link."` (`passwords.sent`, configurable) for a known and an unknown email alike.
///
/// - A form or Inertia visit is redirected back with the status flashed.
/// - JSON gets `200 {"message": status}` (Fortify).
/// - A second request for the same email within a minute, or six from one IP, is a field error on
///   `email` (`passwords.throttled`); a WorkOS outage keeps its `5xx`.
pub async fn send_reset_link(input: ValidRequest<ForgotPassword>) -> laravel::Result<Response> {
    let messages = super::super::config().signin.messages;
    signin::send_reset_link(input.request(), input.email.as_deref().unwrap_or_default())
        .await
        .map_err(|error| error.into_laravel_with(&messages))?;
    Ok(answer(
        input.request(),
        Redirect::back(),
        &messages.reset_link_sent,
    ))
}

/// `POST {prefix}/reset-password {token, password, password_confirmation}`: sets the new password
/// ([`signin::reset_password`]) and redirects to the login page with `status = "Your password has
/// been reset."` (`passwords.reset`). The user isn't signed in: WorkOS just ended every session
/// they had.
///
/// - Errors: `password` gets one message per failed WorkOS rule; a wrong, used or expired token is
///   `email => "This password reset token is invalid."` (`passwords.token`).
/// - JSON gets `200 {"message": status}` (Fortify).
pub async fn reset_password(input: ValidRequest<ResetPassword>) -> laravel::Result<Response> {
    let config = super::super::config();
    signin::reset_password(
        input.token.as_deref().unwrap_or_default(),
        super::password(input.password.as_ref()),
    )
    .await
    .map_err(|error| error.into_laravel_with(&config.signin.messages))?;
    Ok(answer(
        input.request(),
        Redirect::to(config.signin.pages.login()),
        &config.signin.messages.password_reset,
    ))
}

/// `redirect` with `status` flashed, or `200 {"message": status}` for a client that wants JSON.
fn answer(request: &Request, redirect: Redirect, status: &str) -> Response {
    if request.expects_json() {
        return Json(serde_json::json!({ "message": status })).into_response();
    }
    redirect.with("status", status).into_response()
}
