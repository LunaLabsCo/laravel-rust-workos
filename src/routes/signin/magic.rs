//! Magic codes (§5.3): `POST {prefix}/magic-code` emails a code, `POST {prefix}/magic-code/verify`
//! signs in with it. Both are off unless `WORKOS_SIGNIN_MAGIC_CODE=true`.

use laravel::http::Response;
use laravel::rate_limit::Limit;
use laravel::validation::ValidRequest;
use workos::models::CreateMagicCodeAndReturn;
use workos::resources::user_management::{AuthenticateWithMagicAuthParams, CreateMagicAuthParams};

use crate::client::Workos;
use crate::config::Emails;
use crate::error::Error;
use crate::signin::{Action, MagicCodeCreated, PendingState, SignInError, Step};

/// `POST {prefix}/magic-code`'s input.
#[laravel::input]
#[validate(anyone)]
pub struct SendMagicCode {
    /// Where to send the code.
    #[transform(lowercase)]
    #[validate(required, email)]
    email: String,
    /// A WorkOS invitation to accept at sign-in (with `WORKOS_SIGNIN_INVITATIONS=true`).
    invitation_token: Option<String>,
}

/// `POST {prefix}/magic-code` (`email`, `invitation_token?`): asks WorkOS to email a code
/// (`create_magic_auth`) and leaves a `magic-code` pending sign-in. Then the magic-code page
/// (`WORKOS_SIGNIN_MAGIC_CODE_PAGE`, else the login page), with `status = "We sent a code to
/// your email."`; JSON `{"next": "magic-code", "status": …, …props}`.
///
/// **The answer never tells whether the email has an account.** WorkOS refusing the email (an
/// unknown one, with sign-up off) answers exactly like a sent code; the refusal is logged. Only a
/// throttle (ours: 1 a minute per email and 6 per IP; or WorkOS's) and an outage answer
/// differently.
///
/// With `WORKOS_EMAILS=app`, dispatches [`MagicCodeCreated`] for the app's mailer.
pub async fn send_magic_code(input: ValidRequest<SendMagicCode>) -> laravel::Result<Response> {
    let (input, request) = input.into_parts();
    let session = super::session_of(&request)?;
    let config = super::super::config();
    let email = input.email;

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

    let invitation_token = input
        .invitation_token
        .filter(|token| config.signin.invitations && !token.is_empty());
    let (ip_address, user_agent) = super::client(&request);
    let body = CreateMagicCodeAndReturn {
        email: email.clone(),
        invitation_token: invitation_token.clone().map(Into::into),
        ip_address,
        user_agent,
        radar_auth_attempt_id: None,
        signals_id: None,
        locale: config.signin.locale.as_deref().and_then(|l| l.parse().ok()),
    };
    let workos = laravel::resolve::<Workos>().await?;
    let created = workos
        .client()
        .user_management()
        .create_magic_auth(CreateMagicAuthParams::new(body))
        .await;

    let mut state = PendingState::magic_code(&email, crate::signin::now());
    state.invitation_token = invitation_token.map(Into::into);
    match created {
        Ok(magic) => {
            state.radar_auth_attempt_id = magic.radar_auth_attempt_id;
            if config.signin.emails == Emails::App {
                laravel::event::dispatch(MagicCodeCreated {
                    email: magic.email,
                    code: magic.code.expose().to_owned(),
                    expires_at: magic.expires_at,
                    workos_id: magic.user_id,
                })
                .await?;
            }
        }
        Err(error) => {
            let error = SignInError::from_workos(error, Action::Send);
            if !is_refusal(&error) {
                // What the visitor may see: a throttle, and an outage on either side.
                return Err(error.into());
            }
            tracing::warn!(
                %error,
                "laravel-rust-workos: WorkOS refused to create a magic code; answering \"sent\" anyway"
            );
        }
    }
    crate::signin::store(&session, &state);
    super::step_response(&request, state, Some(&config.signin.messages.code_sent)).await
}

/// Whether WorkOS refused this email (an unknown one, a disabled method, an address it rejects),
/// which the visitor must not learn, rather than a throttle, an outage, or our bad API key.
fn is_refusal(error: &SignInError) -> bool {
    match error {
        SignInError::RateLimited { .. } => false,
        SignInError::Server(Error::Api { status, .. }) => {
            (400..500).contains(status) && *status != 401 && *status != 429
        }
        SignInError::Server(_) => false,
        _ => true,
    }
}

/// `POST {prefix}/magic-code/verify`'s input.
#[laravel::input]
#[validate(anyone)]
pub struct VerifyMagicCode {
    /// The emailed code.
    #[validate(required)]
    code: String,
}

/// `POST {prefix}/magic-code/verify` (`code`), on a `magic-code` pending sign-in: signs in with the
/// code (`authenticate_with_magic_auth`), for the email the pending sign-in holds.
///
/// - Right code: signed in (or the next step, such as `verify-email` for an unverified user).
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
    let mut params = AuthenticateWithMagicAuthParams::new(input.code, state.email.clone());
    params.invitation_token.clone_from(&state.invitation_token);
    params
        .radar_auth_attempt_id
        .clone_from(&state.radar_auth_attempt_id);
    (params.ip_address, params.user_agent) = super::client(&request);
    let workos = laravel::resolve::<Workos>().await?;
    let result = workos
        .client()
        .user_management()
        .authenticate_with_magic_auth(params)
        .await;
    // An email WorkOS doesn't know (the send was refused) reads as a wrong code, not as
    // "these credentials do not match": the step mustn't tell accounts apart either.
    super::answer_grant(request, &session, state, result, |error| match error {
        SignInError::InvalidCredentials | SignInError::Server(Error::Api { status: 404, .. }) => {
            SignInError::InvalidCode
        }
        error => error,
    })
    .await
}
