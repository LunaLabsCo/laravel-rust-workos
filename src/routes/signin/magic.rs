//! Magic codes (§5.3): `POST {prefix}/magic-code` emails a code, `POST {prefix}/magic-code/verify`
//! signs in with it. Both are off unless `WORKOS_SIGNIN_MAGIC_CODE=true`.

use laravel::http::Response;
use laravel::rate_limit::Limit;
use laravel::validation::ValidRequest;

use crate::signin::Step;

/// `POST {prefix}/magic-code`'s input.
#[laravel::input]
pub struct SendMagicCode {
    /// Where to send the code.
    #[transform(lowercase)]
    email: Option<String>,
    /// A WorkOS invitation to accept at sign-in (with `WORKOS_SIGNIN_INVITATIONS=true`).
    invitation_token: Option<String>,
    /// The `signals_id` from Radar's browser package, passed through to WorkOS (C8).
    signals_id: Option<String>,
}

/// `POST {prefix}/magic-code` (`email`, `invitation_token?`, `signals_id?`): asks WorkOS to email
/// a code ([`signin::send_magic_code`](crate::signin::send_magic_code)) and leaves a `magic-code`
/// pending sign-in. Then the magic-code page
/// (`WORKOS_SIGNIN_MAGIC_CODE_PAGE`, else the login page), with `status = "We sent a code to
/// your email."`; JSON `{"next": "magic-code", "status": …, …props}`.
///
/// **The answer never tells whether the email has an account.** WorkOS refusing the email (an
/// unknown one, with sign-up off) answers exactly like a sent code; the refusal is logged. Only a
/// throttle (ours: 1 a minute per email and 6 per IP; or WorkOS's) and an outage answer
/// differently.
///
/// With `WORKOS_EMAILS=app`, dispatches [`MagicCodeCreated`](crate::signin::MagicCodeCreated) for the app's mailer.
pub async fn send_magic_code(input: ValidRequest<SendMagicCode>) -> laravel::Result<Response> {
    let (input, request) = input.into_parts();
    let config = super::super::config();
    let email = input.email.as_deref().unwrap_or_default().trim().to_owned();

    super::throttle(
        &format!("workos:magic:{email}"),
        Limit::per_minute(1),
        "email",
    )
    .await?;
    super::throttle(
        &format!("workos:magic-ip:{}", request.ip()),
        Limit::per_minute(6),
        "email",
    )
    .await?;

    let mut send = crate::signin::send_magic_code(request, email);
    if let Some(token) = input
        .invitation_token
        .filter(|token| config.signin.invitations && !token.is_empty())
    {
        send = send.invitation_token(token);
    }
    if let Some(signals_id) = input.signals_id {
        send = send.signals_id(signals_id);
    }
    Ok(send.await?.into_response())
}

/// `POST {prefix}/magic-code/verify`'s input.
#[laravel::input]
pub struct VerifyMagicCode {
    /// The emailed code.
    code: Option<String>,
}

checked_input!(SendMagicCode { "email" => [Required, Email] });
checked_input!(VerifyMagicCode { "code" => [Required] });

/// `POST {prefix}/magic-code/verify` (`code`), on a `magic-code` pending sign-in: signs in with the
/// code ([`signin::magic_code`](crate::signin::magic_code)), for the email the pending sign-in
/// holds.
///
/// - Right code: signed in, or the next step (two-factor, an organization). The code verifies an
///   unverified user's email, so there is no `verify-email` step here (live run).
/// - Wrong or expired code: a field error on `code`; the 3rd ends the sign-in, as on the
///   verify-email step.
/// - No pending sign-in: the login page with "Your sign-in expired.".
pub async fn verify_magic_code(input: ValidRequest<VerifyMagicCode>) -> laravel::Result<Response> {
    let (input, request) = input.into_parts();
    let session = super::session_of(&request)?;
    let state = match super::pending_on(&request, &session, Step::MagicCode) {
        Ok(state) => state,
        Err(answer) => return answer,
    };
    let asks = super::Asks::of(&request);
    let result = crate::signin::magic_code(request, super::given(input.code)).await;
    super::answer(asks, &session, result, super::Restart::from(&state)).await
}
