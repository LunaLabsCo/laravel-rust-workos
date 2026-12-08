//! Password reset (§5.7 of `docs/design/custom-signin.md`): [`send_reset_link`] and
//! [`reset_password`]. The routes `POST {prefix}/forgot-password` and `POST {prefix}/reset-password`
//! are built from them; an app calls them from its own handlers too, such as an account page's
//! "email me a reset link" for a signed-in member.

use laravel::http::Request;
use laravel::rate_limit::{self, Limit};
use workos::enums::CreatePasswordResetTokenLocale as Locale;
use workos::resources::user_management::{ConfirmPasswordResetParams, ResetPasswordParams};
use workos::{CreatePasswordReset, CreatePasswordResetToken};

use super::config::{Emails, SigninConfig};
use super::error::{Action, SignInError};
use super::events::PasswordResetLinkCreated;
use crate::client::Workos;
use crate::store::Profile;

/// Reset links per email: one a minute, like Laravel's password broker.
const PER_EMAIL: u32 = 1;

/// Reset links per client IP, a minute. WorkOS sees the app server's IP, not the visitor's.
const PER_IP: u32 = 6;

/// Starts a password reset for `email`: WorkOS creates a reset token and, by default, emails the
/// link (in `WORKOS_LOCALE`). With `WORKOS_EMAILS=app`, dispatches
/// [`PasswordResetLinkCreated`] for the app's mailer instead.
///
/// It answers `Ok(())` for an unknown email too, without dispatching anything, so the response
/// never reveals whether an account exists. Laravel Rust's password broker does the same.
///
/// ```ignore
/// // An account page's "email me a reset link":
/// signin::send_reset_link(&request, &member.email).await?;
/// ```
///
/// # Errors
///
/// - [`SignInError::ResetThrottled`] for a second link to the same email within a minute, six
///   from one IP within a minute, or WorkOS's own limit (3 a minute per email).
/// - [`SignInError::Server`] when WorkOS fails or refuses the call for another reason.
/// - [`SignInError::Framework`] when the throttle's cache or an event listener fails.
pub async fn send_reset_link(request: &Request, email: &str) -> Result<(), SignInError> {
    let email = email.trim().to_lowercase();
    // Every attempt counts, for known and unknown emails alike.
    let by_ip = format!("workos:reset-ip:{}", request.ip());
    if rate_limit::attempt(&by_ip, Limit::per_minute(PER_IP))
        .await?
        .is_err()
    {
        return Err(SignInError::ResetThrottled);
    }
    let by_email = format!("workos:reset:{email}");
    if rate_limit::attempt(&by_email, Limit::per_minute(PER_EMAIL))
        .await?
        .is_err()
    {
        return Err(SignInError::ResetThrottled);
    }

    let config = crate::routes::config();
    let workos = laravel::resolve::<Workos>().await?;
    let params = ResetPasswordParams::new(CreatePasswordResetToken {
        email: email.clone(),
        locale: locale(&config.signin),
    });
    let reset = match workos
        .client()
        .user_management()
        .reset_password(params)
        .await
    {
        Ok(reset) => reset,
        // WorkOS answers `404 entity_not_found` for an email it doesn't know (C0 spike).
        Err(workos::Error::Api(api)) if api.status == 404 => {
            tracing::debug!("laravel-rust-workos: no WorkOS user for a password reset request");
            return Ok(());
        }
        Err(error) => {
            return Err(match SignInError::from_workos(error, Action::Send) {
                SignInError::RateLimited { .. } => SignInError::ResetThrottled,
                other => other,
            });
        }
    };

    if config.signin.emails == Emails::App {
        let token = reset.password_reset_token.expose().to_owned();
        laravel::event::dispatch(PasswordResetLinkCreated {
            url: reset_url(&config.signin, &token),
            email: reset.email,
            token,
        })
        .await?;
    }
    Ok(())
}

/// Sets a new password with the token from a reset link. WorkOS verifies the email and **ends
/// every session the user has**: a browser or device signed in as them is logged out at its next
/// token refresh (within the access token's lifetime, about five minutes).
///
/// It doesn't sign the user in, like Laravel Rust's `Passwords::reset`. Returns the WorkOS user.
///
/// There are no local strength rules: WorkOS's password policy decides.
///
/// # Errors
///
/// - [`SignInError::InvalidResetToken`] for a wrong, used or expired token (`passwords.token`).
/// - [`SignInError::WeakPassword`] with one message per failed rule.
/// - [`SignInError::Server`] when WorkOS fails or refuses the call for another reason.
pub async fn reset_password(token: &str, password: &str) -> Result<Profile, SignInError> {
    let workos = laravel::resolve::<Workos>().await?;
    let params = ConfirmPasswordResetParams::new(CreatePasswordReset {
        token: token.to_owned().into(),
        new_password: password.to_owned().into(),
    });
    match workos
        .client()
        .user_management()
        .confirm_password_reset(params)
        .await
    {
        Ok(response) => {
            // WorkOS answers with the user as it was before the reset, so an unverified user
            // reads `email_verified: false`; the email is verified by the time it answers (live
            // run, `docs/research/live-signin.md`). The emailed token proved the address.
            let mut profile = Profile::from(response.user);
            profile.email_verified = true;
            Ok(profile)
        }
        Err(error) => Err(SignInError::from_workos(error, Action::ResetPassword)),
    }
}

/// `WORKOS_LOCALE`, which boot checked.
fn locale(config: &SigninConfig) -> Option<Locale> {
    config
        .locale
        .as_deref()
        .and_then(|locale| locale.parse().ok())
}

/// The app's reset page, absolute, with `token` in its query.
fn reset_url(config: &SigninConfig, token: &str) -> String {
    let page = config
        .pages
        .reset_password
        .as_deref()
        .unwrap_or(super::config::Pages::DEFAULT_RESET_PASSWORD);
    let page = if page.contains("://") {
        page.to_owned()
    } else {
        laravel::url::to(page)
    };
    with_token(&page, token)
}

/// `page` with `token=…` added to its query (before any `#fragment`).
fn with_token(page: &str, token: &str) -> String {
    let (page, fragment) = page
        .split_once('#')
        .map_or((page, None), |(page, fragment)| (page, Some(fragment)));
    let token: String = url::form_urlencoded::byte_serialize(token.as_bytes()).collect();
    let separator = if page.contains('?') { '&' } else { '?' };
    let mut url = format!("{page}{separator}token={token}");
    if let Some(fragment) = fragment {
        url.push('#');
        url.push_str(fragment);
    }
    url
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_token_joins_the_query() {
        assert_eq!(
            with_token("https://app.test/reset-password", "a b+c"),
            "https://app.test/reset-password?token=a+b%2Bc"
        );
        assert_eq!(
            with_token("https://app.test/senha?lang=pt", "t"),
            "https://app.test/senha?lang=pt&token=t"
        );
        assert_eq!(
            with_token("https://app.test/reset#form", "t"),
            "https://app.test/reset?token=t#form"
        );
    }

    #[test]
    fn the_locale_is_workos_s() {
        let mut config = SigninConfig::default();
        assert_eq!(locale(&config), None);
        config.locale = Some("pt-BR".into());
        assert!(matches!(locale(&config), Some(l) if !matches!(l, Locale::Unknown(_))));
    }
}
