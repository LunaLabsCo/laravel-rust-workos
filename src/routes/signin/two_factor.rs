//! The TOTP step (§5.6): `mfa_challenge` and `mfa_enrollment` from any grant leave a `two-factor`
//! or `two-factor-enrol` pending sign-in, and the code from the user's authenticator app finishes
//! it. Fortify's path and field: `POST /two-factor-challenge {code}`.

use laravel::http::Response;
use laravel::rate_limit::Limit;
use laravel::validation::ValidRequest;

use crate::signin::Step;

/// `POST {prefix}/two-factor-challenge`'s input.
#[laravel::input]
pub struct TwoFactorChallenge {
    /// The 6-digit code from the authenticator app.
    #[serde(default)]
    code: String,
}

checked_input!(TwoFactorChallenge { "code" => [Required] });

/// `POST {prefix}/two-factor-challenge` (`code`), on a `two-factor` or `two-factor-enrol` pending
/// sign-in: completes the sign-in with a TOTP code
/// ([`signin::two_factor`](crate::signin::two_factor)). The enrolment step posts here too, once
/// the visitor has scanned the QR code from [`props`](crate::signin::props).
///
/// - Right code: signed in, then where the sign-in started (a library caller's `return_to`), else
///   the intended URL, else `WORKOS_HOME`; JSON `{"next": null, "redirect": …}`. An organization
///   to pick answers with that step instead.
/// - Wrong code: a field error on `code`. The 3rd ends the sign-in: back to the login page with
///   "Too many attempts. Please start again."
/// - Five codes a minute per email, like Fortify's `two-factor` limiter; more is a field error on
///   `code`.
/// - No pending sign-in, or an expired one: the login page with "Your sign-in expired.". Another
///   step: that step's page (JSON `409 {"next": …}`).
pub async fn two_factor_challenge(
    input: ValidRequest<TwoFactorChallenge>,
) -> laravel::Result<Response> {
    let (input, request) = input.into_parts();
    let session = super::session_of(&request)?;
    // Either TOTP step; any other is "the wrong step" in `pending_on`.
    let step = match crate::signin::load(&session) {
        Some(state) if state.step == Step::TwoFactorEnrol => Step::TwoFactorEnrol,
        _ => Step::TwoFactor,
    };
    let state = match super::pending_on(&request, &session, step) {
        Ok(state) => state,
        Err(answer) => return answer,
    };
    super::throttle(
        &format!("workos:two-factor:{}", state.email.to_lowercase()),
        Limit::per_minute(5),
        "code",
    )
    .await?;
    let asks = super::Asks::of(&request);
    let result = crate::signin::two_factor(request, input.code).await;
    super::answer(asks, &session, result, super::Restart::from(&state)).await
}
