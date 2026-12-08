use laravel::http::{Request, Response};

use crate::error::Error;
use crate::session::LoginState;

/// `GET {prefix}/callback`: checks `state` in constant time (403 on mismatch, like PHP),
/// exchanges the code with PKCE (passing `ip_address`/`user_agent`), syncs the user into the store,
/// logs them in, stores the [`TokenSet`](crate::session::TokenSet), dispatches
/// [`SignedIn`](crate::events::SignedIn) (and [`UserRegistered`](crate::events::UserRegistered)
/// for a new user), then redirects to the intended URL, the previous URL, or `WORKOS_HOME` (see the login route).
///
/// With the `signin` feature, a code WorkOS won't exchange until another step is done (verify the
/// email, pick an organization, TOTP) starts that step: the pending sign-in is stored and the
/// callback redirects to the step's page, and the step lands where this login would have.
/// A login that carried a WorkOS invitation (`?invitation_token=`, with
/// `WORKOS_SIGNIN_INVITATIONS=true`) dispatches
/// [`InvitationAccepted`](crate::signin::InvitationAccepted) after `SignedIn` when the user who
/// signed in has the invited email, here or at the end of the step.
/// `sso_required` restarts the login through the connection WorkOS names, and
/// `organization_authentication_methods_required` goes back to the login page with the allowed
/// methods ([`signin::props`](crate::signin::props)).
///
/// Errors: a missing, stale or wrong `state` is a `403` (PHP's `abort(403)`); a callback `error`
/// (the user cancelled) or a code WorkOS rejects is a `400`; a WorkOS failure on our side (bad API
/// key, outage) is a `5xx`.
pub async fn callback(request: Request) -> laravel::Result<Response> {
    #[cfg(feature = "session-laravel")]
    {
        laravel_session(request).await
    }
    #[cfg(not(feature = "session-laravel"))]
    {
        todo!("S3: read the login state from the sealed `wos-pending` cookie")
    }
}

#[cfg(feature = "session-laravel")]
async fn laravel_session(request: Request) -> laravel::Result<Response> {
    use laravel::session::Session;
    use workos::resources::user_management::AuthenticateWithCodeParams;

    use crate::client::Workos;
    use crate::error::ResultExt;
    use crate::session::LOGIN_STATE_KEY;

    let session = request.extension::<Session>().cloned().ok_or_else(|| {
        laravel::Error::msg(
            "the WorkOS callback route needs a session: register it in the `web` group",
        )
    })?;

    // Single use: a replayed or second callback finds no pending login.
    let pending = check_state(
        super::query(&request, "state").as_deref(),
        session.pull::<LoginState>(LOGIN_STATE_KEY),
    )
    .into_laravel()?;
    let code = callback_code(
        super::query(&request, "code"),
        super::query(&request, "error"),
        super::query(&request, "error_description"),
    )
    .into_laravel()?;

    let mut params = AuthenticateWithCodeParams::new(code);
    params.code_verifier = Some(pending.code_verifier.clone());
    // For WorkOS Radar.
    params.ip_address = Some(request.ip().to_string());
    params.user_agent = request.header("user-agent").map(str::to_owned);
    let workos = laravel::resolve::<Workos>().await?;
    let response = match workos
        .client()
        .user_management()
        .authenticate_with_code(params)
        .await
    {
        Ok(response) => response,
        Err(error) => {
            // A direct provider or connection may need another step first (`signin` feature).
            #[cfg(feature = "signin")]
            let error = match super::signin::callback_answer(
                &request,
                &session,
                error,
                pending.previous_url.clone(),
                pending.invitation.clone(),
            )
            .await
            {
                Ok(answer) => return answer,
                Err(error) => error,
            };
            return Err(Error::from_code_exchange(error).into_laravel());
        }
    };

    let inertia = super::is_inertia(&request);
    // A sign-in that finished here replaces any custom sign-in left half done (§4.2).
    #[cfg(feature = "signin")]
    crate::signin::forget(&session);
    #[cfg(feature = "signin")]
    let invited = (response.user.id.clone(), response.user.email.clone());
    #[cfg_attr(not(feature = "signin"), allow(unused_variables))]
    let user_id = super::complete::complete_sign_in(request, &session, response).await?;
    #[cfg(feature = "signin")]
    if let Some(invitation) = pending.invitation.clone() {
        let (workos_id, email) = invited;
        crate::signin::invitation_accepted(invitation, &email, workos_id, user_id).await?;
    }
    // The login used the intended URL (if any); forget it, like `Redirect::intended`.
    session.forget(super::login::INTENDED_KEY);

    let to = pending.previous_url.unwrap_or_else(|| super::config().home);
    super::redirect(inertia, &to)
}

/// PHP's `ensureStateIsValid`: the `state` query parameter must equal the stored one. Anything
/// else (no stored login, no `state`, a different one) is a `403`.
fn check_state(given: Option<&str>, pending: Option<LoginState>) -> Result<LoginState, Error> {
    let pending = pending.ok_or(Error::NoPendingLogin)?;
    match given {
        Some(given) if super::constant_time_eq(given, &pending.state) => Ok(pending),
        _ => Err(Error::StateMismatch),
    }
}

/// The authorization code, or the OAuth `error` WorkOS sent instead (such as `access_denied`).
fn callback_code(
    code: Option<String>,
    error: Option<String>,
    description: Option<String>,
) -> Result<String, Error> {
    match code.filter(|code| !code.is_empty()) {
        Some(code) => Ok(code),
        None => Err(Error::Callback {
            error: error.unwrap_or_else(|| "missing_code".to_owned()),
            description,
        }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pending(state: &str) -> LoginState {
        serde_json::from_value(serde_json::json!({
            "state": state,
            "code_verifier": "verifier",
            "previous_url": null,
        }))
        .expect("login state")
    }

    /// PHP's `AuthKitAuthenticationRequestTest` table: each case is a `403`.
    #[test]
    fn every_bad_state_is_a_403() {
        let cases: [(&str, Option<&str>, Option<LoginState>); 5] = [
            ("state missing from the request and the session", None, None),
            ("state present but no session state", Some("abc"), None),
            ("state missing from the request", None, Some(pending("abc"))),
            ("mismatched state", Some("xyz"), Some(pending("abc"))),
            ("a prefix of the state", Some("ab"), Some(pending("abc"))),
        ];
        for (case, given, stored) in cases {
            let error = check_state(given, stored).expect_err(case);
            assert_eq!(error.status(), 403, "{case}");
        }
        assert_eq!(
            check_state(Some("abc"), Some(pending("abc")))
                .expect("matches")
                .state,
            "abc"
        );
    }

    #[test]
    fn a_callback_error_instead_of_a_code_is_a_400() {
        assert_eq!(callback_code(Some("c".into()), None, None).unwrap(), "c");
        let error = callback_code(
            None,
            Some("access_denied".into()),
            Some("The user cancelled".into()),
        )
        .unwrap_err();
        assert!(matches!(&error, Error::Callback { error, .. } if error == "access_denied"));
        assert_eq!(error.status(), 400);
        let missing = callback_code(Some(String::new()), None, None).unwrap_err();
        assert!(matches!(&missing, Error::Callback { error, .. } if error == "missing_code"));
    }
}
