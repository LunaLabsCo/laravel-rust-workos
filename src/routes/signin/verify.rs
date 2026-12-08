//! The email-verification step (§5.4): `email_verification_required` from any grant leaves a
//! `verify-email` pending sign-in; WorkOS has already emailed the code.

use laravel::http::{IntoResponse, Redirect, Response};
use laravel::rate_limit::Limit;
use laravel::validation::ValidRequest;
use workos::models::SendVerificationEmail;
use workos::resources::user_management::{
    AuthenticateWithEmailVerificationParams, SendVerificationEmailParams,
};

use crate::client::Workos;
use crate::signin::{Action, SignInError, Step};

/// `POST {prefix}/email/verify`'s input.
#[laravel::input]
#[validate(anyone)]
pub struct VerifyEmail {
    /// The code WorkOS emailed.
    #[validate(required)]
    code: String,
}

/// `POST {prefix}/email/verify` (`code`), on a `verify-email` pending sign-in: completes the
/// sign-in with the emailed code (`authenticate_with_email_verification`).
///
/// - Right code: signed in, then the intended URL (or `WORKOS_HOME`); JSON `{"next": null,
///   "redirect": …}`. A further step (TOTP, organization) answers with that step instead.
/// - Wrong or expired code: a field error on `code`. The 3rd wrong code ends the sign-in (WorkOS
///   locks it after 3): back to the login page with "Too many attempts. Please start again."
/// - No pending sign-in, or an expired one: the login page with "Your sign-in expired.".
pub async fn verify_email(input: ValidRequest<VerifyEmail>) -> laravel::Result<Response> {
    let (input, request) = input.into_parts();
    let session = super::session_of(&request)?;
    let state = match super::pending_on(&request, &session, Step::VerifyEmail) {
        Ok(state) => state,
        Err(answer) => return answer,
    };
    let Some(token) = state.token.clone() else {
        return super::start_again(&request, &session, SignInError::PendingExpired);
    };
    let mut params = AuthenticateWithEmailVerificationParams::new(input.code, token);
    (params.ip_address, params.user_agent) = super::client(&request);
    let workos = laravel::resolve::<Workos>().await?;
    let result = workos
        .client()
        .user_management()
        .authenticate_with_email_verification(params)
        .await;
    super::answer_grant(request, &session, state, result, |error| error).await
}

/// `POST {prefix}/email/verification-notification`, on a `verify-email` pending sign-in: emails
/// a new code (`send_verification_email`) and restarts the sign-in's 15 minutes, since WorkOS's
/// pending token accepts the new code (C0 spike). Fortify's answer: back, with `status =
/// "verification-link-sent"`; JSON `202`.
///
/// One per minute per user (WorkOS allows 3); more is a field error on `code`.
pub async fn resend_verification(request: laravel::http::Request) -> laravel::Result<Response> {
    let session = super::session_of(&request)?;
    let mut state = match super::pending_on(&request, &session, Step::VerifyEmail) {
        Ok(state) => state,
        Err(answer) => return answer,
    };
    let workos = laravel::resolve::<Workos>().await?;
    let users = workos.client().user_management();

    // `email_verification_required` carries no user (C0 spike): its verification record does.
    let user_id = match state.user_id.clone() {
        Some(user_id) => user_id,
        None => {
            let Some(id) = state.email_verification_id.clone() else {
                return super::start_again(&request, &session, SignInError::PendingExpired);
            };
            let verification = users
                .get_email_verification(&id)
                .await
                .map_err(|error| SignInError::from_workos(error, Action::Send))?;
            state.user_id = Some(verification.user_id.clone());
            crate::signin::store(&session, &state);
            verification.user_id
        }
    };

    super::throttle(
        &format!("workos:verify:{user_id}"),
        Limit::per_minute(1),
        "code",
    )
    .await?;

    let config = super::super::config();
    let body = SendVerificationEmail {
        locale: config.signin.locale.as_deref().and_then(|l| l.parse().ok()),
    };
    users
        .send_verification_email(&user_id, SendVerificationEmailParams::new(body))
        .await
        .map_err(|error| SignInError::from_workos(error, Action::Send))?;

    // A new code: a new 15 minutes, and a fresh count of wrong codes.
    state.created_at = crate::signin::now();
    state.failures = 0;
    crate::signin::store(&session, &state);

    if request.expects_json() {
        return Ok(Response::new("").with_status(202));
    }
    Ok(Redirect::back()
        .with("status", VERIFICATION_LINK_SENT)
        .into_response())
}

/// Fortify's `status` after a verification email is sent.
pub const VERIFICATION_LINK_SENT: &str = "verification-link-sent";
