//! Radar's email challenge (§5.9, C8): `radar_email_challenge` from any grant leaves a `radar`
//! pending sign-in; WorkOS has already emailed the code.

use laravel::http::Response;
use laravel::rate_limit::Limit;
use laravel::validation::ValidRequest;

use crate::signin::Step;

/// `POST {prefix}/radar-challenge`'s input.
#[laravel::input]
pub struct RadarChallenge {
    /// The code WorkOS emailed.
    code: Option<String>,
}

checked_input!(RadarChallenge { "code" => [Required] });

/// `POST {prefix}/radar-challenge` (`code`), on a `radar` pending sign-in: completes the sign-in
/// with the code Radar emailed ([`signin::radar_challenge`](crate::signin::radar_challenge)).
///
/// - Right code: signed in, then where the sign-in started (a library caller's `return_to`), else
///   the intended URL, else `WORKOS_HOME`; JSON `{"next": null, "redirect": …}`. A further step
///   answers with that step instead.
/// - Wrong code: a field error on `code`. The 3rd ends the sign-in: back to the login page with
///   "Too many attempts. Please start again."
/// - Radar blocks the attempt (`policy_denied`): the login page with "We couldn't sign you in.
///   Please contact support.".
/// - Five codes a minute per email; more is a field error on `code`.
/// - No pending sign-in, or an expired one: the login page with "Your sign-in expired.". Another
///   step: that step's page (JSON `409 {"next": …}`).
pub async fn radar_challenge(input: ValidRequest<RadarChallenge>) -> laravel::Result<Response> {
    let (input, request) = input.into_parts();
    let session = super::session_of(&request)?;
    let state = match super::pending_on(&request, &session, Step::Radar) {
        Ok(state) => state,
        Err(answer) => return answer,
    };
    super::throttle(
        &format!("workos:radar:{}", state.email.to_lowercase()),
        Limit::per_minute(5),
        "code",
    )
    .await?;
    let asks = super::Asks::of(&request);
    let result = crate::signin::radar_challenge(request, super::given(input.code)).await;
    super::answer(asks, &session, result, super::Restart::from(&state)).await
}
