//! The AuthKit callback's continuations (§3.3 of `docs/design/custom-signin.md`, C7).
//!
//! A direct provider or connection (`GET {prefix}/login?provider=GoogleOAuth`) can come back with
//! a code that WorkOS won't exchange yet: the email needs verifying, the user picks an
//! organization, MFA, or the email's domain requires SSO. Hosted AuthKit handles those in its own
//! UI, so only the `signin` feature's buttons meet them.

use laravel::http::{Request, Response};
use laravel::session::Session;
use serde::Deserialize;

use super::Restart;
use crate::signin::{Action, Continuation, Invitation, PendingState, SignInError};

/// Answers a failed code exchange that is a continuation or a redirect elsewhere:
/// - a continuation stores a pending sign-in that lands on `previous_url` once done (with the
///   login's `invitation`, for the step's `InvitationAccepted`), and redirects to its step's page;
/// - `sso_required` starts a login through the connection WorkOS named;
/// - `organization_authentication_methods_required` goes to the login page with the allowed
///   methods.
///
/// `Err` gives the error back for the callback's usual answer.
pub(crate) async fn answer(
    request: &Request,
    session: &Session,
    error: workos::Error,
    previous_url: Option<String>,
    invitation: Option<Invitation>,
) -> Result<laravel::Result<Response>, workos::Error> {
    if let Some(continuation) = Continuation::from_workos(&error) {
        let mut state = PendingState::from_continuation(continuation, "", crate::signin::now());
        state.return_to = previous_url;
        // The step that finishes the sign-in dispatches `InvitationAccepted` (`outcome::finish`).
        state.invitation = invitation;
        crate::signin::store(session, &state);
        return Ok(crate::signin::next(request, state, None)
            .await
            .map(crate::signin::Next::into_response)
            .map_err(laravel::Error::from));
    }
    let workos::Error::Api(api) = &error else {
        return Err(error);
    };
    let body: Body = serde_json::from_slice(&api.raw_body).unwrap_or_default();
    if !matches!(
        body.code.or(body.error).as_deref(),
        Some("sso_required" | "organization_authentication_methods_required")
    ) {
        return Err(error);
    }
    let restart = Restart {
        email: body.email,
        return_to: previous_url,
    };
    let error = SignInError::from_workos(error, Action::SignIn);
    Ok(
        match super::elsewhere(super::Asks::of(request), session, error, restart).await {
            Ok(answer) => answer,
            Err(error) => Err(error.into()),
        },
    )
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct Body {
    code: Option<String>,
    error: Option<String>,
    email: Option<String>,
}
