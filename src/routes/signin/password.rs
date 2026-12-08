use std::time::Duration;

use laravel::hash::Password;
use laravel::http::{Request, Response};
use laravel::rate_limit::{self, Limit};
use laravel::validation::InvalidInput;

use crate::signin::{self, SignInError};

/// Breeze's `LoginRequest`: five failed attempts a minute per email and IP.
const LIMIT: Limit = Limit::per_minute(5);

/// What `POST {prefix}/login` validates.
#[laravel::input]
struct Login {
    #[transform(lowercase)]
    email: Option<String>,
    password: Option<Password>,
    /// A WorkOS invitation to accept (with `WORKOS_SIGNIN_INVITATIONS=true`; ignored otherwise).
    invitation_token: Option<String>,
    /// The `signals_id` from Radar's browser package, passed through to WorkOS (C8).
    signals_id: Option<String>,
}

checked_input!(Login {
    "email" => [Required, Email],
    "password" => [Required],
});

/// `POST {prefix}/login` (`signin` feature, `WORKOS_SIGNIN_PASSWORD`): password sign-in, Breeze's
/// `LoginRequest` over WorkOS's password grant ([`signin::password`]).
///
/// - Validates `email` (required, an email, lowercased) and `password` (required).
/// - Throttles like Breeze: five failed attempts a minute per `workos:login:{email}|{ip}`; the
///   sixth answers `email => "Too many login attempts. Please try again in N seconds."`
///   (`auth.throttle`) without calling WorkOS. A sign-in, or a correct password that leads to a
///   step, clears the count.
/// - A wrong password and an unknown email answer the same `email => "These credentials do not
///   match our records."` (`auth.failed`).
/// - With `WORKOS_SIGNIN_INVITATIONS=true`, an `invitation_token` is checked (pending, for this
///   email) and accepted at the grant ([`signin::PasswordSignIn::invitation_token`]).
/// - A `signals_id` from Radar's browser package goes to WorkOS with the grant. A Radar block
///   (`policy_denied`) is the login page with "We couldn't sign you in. Please contact
///   support."; it doesn't count as a failed attempt.
/// - Success redirects to the intended URL, else `WORKOS_HOME`; a step redirects to its page. A
///   request that expects JSON gets `200 {"next": null, "redirect": …}` or `200 {"next": "<step>",
///   …props}`, and errors as `422 {message, errors}`.
///
/// Guests only (`RedirectIfAuthenticated`), CSRF-protected by the `web` group.
pub async fn password_login(request: Request) -> laravel::Result<Response> {
    let input: Login = request.validate().await?;
    // The same address the call sends WorkOS, so spaces or case don't give fresh attempts.
    let email = input
        .email
        .as_deref()
        .unwrap_or_default()
        .trim()
        .to_lowercase();
    let key = format!("workos:login:{email}|{}", request.ip());
    if let Err(too_many) = rate_limit::check(&key, LIMIT).await? {
        let seconds = seconds_until(too_many.retry_after().into());
        let messages = crate::routes::config().signin.messages;
        return Err(InvalidInput::new()
            .with("email", messages.throttle(seconds))
            .into());
    }
    let session = super::session_of(&request)?;
    let asks = super::Asks::of(&request);
    let intended = session
        .get::<String>(crate::routes::INTENDED_KEY)
        .and_then(|url| crate::routes::same_origin(&url, &request.origin()));
    let mut sign_in = signin::password(request, &email, super::password(input.password.as_ref()));
    if let Some(token) = input
        .invitation_token
        .filter(|token| crate::routes::config().signin.invitations && !token.is_empty())
    {
        sign_in = sign_in.invitation_token(token);
    }
    if let Some(signals_id) = input.signals_id {
        sign_in = sign_in.signals_id(signals_id);
    }
    let result = sign_in.await;
    match &result {
        Ok(_) => rate_limit::clear(&key).await?,
        Err(SignInError::InvalidCredentials) => rate_limit::hit(&key, LIMIT).await?,
        Err(_) => {}
    }
    // An SSO restart lands where this sign-in would have: the intended URL, which the callback
    // only knows as its login's previous URL. Left in the session, like `Redirect::intended`
    // until it is used.
    let restart = super::Restart {
        email: Some(email),
        return_to: intended,
    };
    super::answer(asks, &session, result, restart).await
}

/// Whole seconds until `wait` is over, at least one (Laravel's `availableIn`).
fn seconds_until(wait: Duration) -> u64 {
    let seconds = wait.as_secs() + u64::from(wait.subsec_nanos() > 0);
    seconds.max(1)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_wait_rounds_up_to_whole_seconds() {
        assert_eq!(seconds_until(Duration::from_millis(11_200)), 12);
        assert_eq!(seconds_until(Duration::from_secs(12)), 12);
        assert_eq!(seconds_until(Duration::ZERO), 1);
    }
}
