//! Sign-up (§5.2): `POST {prefix}/register`, built on [`signin::register`](crate::signin::register).

use laravel::hash::Password;
use laravel::http::{Response, StatusCode};
use laravel::rate_limit::Limit;
use laravel::validation::ValidRequest;

use crate::signin::{self, Outcome};

/// Sign-ups a minute per client IP. WorkOS sees the app server's IP, not the visitor's.
const PER_IP: u32 = 5;

/// `POST {prefix}/register`'s input (Fortify's fields).
#[laravel::input]
pub struct Register {
    #[transform(lowercase)]
    email: Option<String>,
    password: Option<Password>,
    first_name: Option<String>,
    last_name: Option<String>,
    /// A WorkOS invitation to accept (with `WORKOS_SIGNIN_INVITATIONS=true`).
    invitation_token: Option<String>,
    /// The `signals_id` from Radar's browser package, passed through to WorkOS (C8).
    signals_id: Option<String>,
}

checked_input!(Register {
    "email" => [Required, Email],
    "password" => [Required, Confirmed],
});

/// `POST {prefix}/register` (`email`, `password`, `password_confirmation`, `first_name?`,
/// `last_name?`, `invitation_token?`, `signals_id?`): sign-up, then sign-in ([`signin::register`]).
///
/// - **Off by default.** Registered with `WORKOS_SIGNIN_REGISTER=true`, or with
///   `WORKOS_SIGNIN_INVITATIONS=true` for invitation sign-up only: then a request without an
///   `invitation_token` is a `404`, as is any request when neither is on.
/// - Throttled to 5 a minute per IP; over it, `email => "Too many login attempts. Please try again
///   in N seconds."`.
/// - No local password rules: WorkOS's policy is the one that counts, and each rule that fails is
///   a message on `password`. A taken email is `email => "The email has already been taken."`
///   (Breeze's `unique`).
/// - The usual answer is the `verify-email` step (WorkOS always verifies emails), or, with a
///   fresh invitation, signed in to the intended URL. JSON gets `201 {"next": null, "redirect":
///   …}` once signed in (Fortify's `201`), `200 {"next": "<step>", …props}` for a step, and
///   `422 {message, errors}`.
///
/// A visitor can never sign up with an unverified address marked verified: only the library's
/// [`email_verified`](crate::signin::Registration::email_verified) does that.
pub async fn sign_up(input: ValidRequest<Register>) -> laravel::Result<Response> {
    let (input, request) = input.into_parts();
    let config = super::super::config();
    let invitation_token = input
        .invitation_token
        .filter(|token| config.signin.invitations && !token.is_empty());
    if !config.signin.register && invitation_token.is_none() {
        return Err(laravel::abort(404));
    }
    super::throttle(
        &format!("workos:register:{}", request.ip()),
        Limit::per_minute(PER_IP),
        "email",
    )
    .await?;

    let session = super::session_of(&request)?;
    let asks = super::Asks::of(&request);
    let email = input.email.as_deref().unwrap_or_default().trim().to_owned();
    let mut registration =
        signin::register(request, &email, super::password(input.password.as_ref()));
    if let Some(first_name) = input.first_name {
        registration = registration.first_name(first_name);
    }
    if let Some(last_name) = input.last_name {
        registration = registration.last_name(last_name);
    }
    if let Some(token) = invitation_token {
        registration = registration.invitation_token(token);
    }
    if let Some(signals_id) = input.signals_id {
        registration = registration.signals_id(signals_id);
    }
    let result = registration.await;
    let created = asks.json && matches!(result, Ok(Outcome::SignedIn(_)));
    let restart = super::Restart {
        email: Some(email),
        return_to: None,
    };
    let mut response = super::answer(asks, &session, result, restart).await?;
    if created {
        *response.status_mut() = StatusCode::CREATED;
    }
    Ok(response)
}
