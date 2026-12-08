//! The tail every successful sign-in shares: the AuthKit callback today, and each custom sign-in
//! grant (`signin` feature).

use laravel::http::Request;
use laravel::session::Session;
use workos::AuthenticateResponse;

use crate::claims::Claims;
use crate::client::Workos;
use crate::error::{Error, ResultExt};
use crate::events::SignedIn;
use crate::session::laravel::SessionLogin;
use crate::session::{SESSION_KEY, TokenSet};
use crate::store::{Profile, Refused};

/// Signs in the user WorkOS just authenticated:
///
/// 1. reads the claims from the access token (it comes straight from WorkOS's API, over TLS, for
///    our API key: like PHP, no JWKS round trip; the session middleware verifies it after);
/// 2. syncs the [`Profile`] into the store, dispatches `UserRegistered` for a new user, and logs
///    the session guard in, which regenerates the session ID ([`SessionLogin::sign_in`]);
/// 3. stores the [`TokenSet`] in the session, after the regenerate (PHP stores them after too);
/// 4. dispatches [`SignedIn`].
///
/// Returns the local user's ID (serialized). When the store refuses the user
/// ([`Refused`](crate::store::Refused), or [`Error::UserConflict`](crate::error::Error)), the
/// WorkOS session WorkOS just created is revoked before the error is returned, so none is left
/// behind; no tokens reach the session.
///
/// The caller picks the redirect: the callback's previous URL, or a sign-in route's
/// `Redirect::intended`.
pub(crate) async fn complete_sign_in(
    request: Request,
    session: &Session,
    response: AuthenticateResponse,
) -> laravel::Result<serde_json::Value> {
    let claims = Claims::decode_unverified(response.access_token.expose()).into_laravel()?;
    let tokens = TokenSet::new(response.access_token, response.refresh_token)
        .with_impersonator(response.impersonator);
    let organization_id = response.organization_id.or_else(|| claims.org_id.clone());
    let profile = Profile::from(response.user);

    let login = laravel::resolve::<SessionLogin>().await?;
    let (parts, _body) = request.into_http().into_parts();
    let user = match login.sign_in(&parts, &profile).await {
        Ok(user) => user,
        Err(error) => {
            if is_refusal(&error) {
                revoke(&claims.sid).await;
            }
            return Err(error);
        }
    };
    session.put(SESSION_KEY, &tokens);

    laravel::event::dispatch(SignedIn {
        workos_id: profile.workos_id.clone(),
        user_id: Some(user.user_id.clone()),
        session_id: claims.sid,
        organization_id,
    })
    .await?;
    Ok(user.user_id)
}

/// Whether the store refused the user on purpose ([`Refused`], or a local user holding the
/// email), rather than failing.
fn is_refusal(error: &laravel::Error) -> bool {
    error.is::<Refused>()
        || matches!(
            error.downcast_ref::<Error>(),
            Some(Error::UserConflict { .. })
        )
}

/// Ends WorkOS session `sid`, which a refused sign-in would otherwise leave behind. A failure is
/// logged: the refusal stands either way, and the browser never got the tokens.
async fn revoke(sid: &str) {
    use workos::RevokeSession;
    use workos::resources::user_management::RevokeSessionParams;

    let result = match laravel::resolve::<Workos>().await {
        Ok(workos) => workos
            .client()
            .user_management()
            .revoke_session(RevokeSessionParams::new(RevokeSession {
                session_id: sid.to_owned(),
            }))
            .await
            .map_err(|error| error.to_string()),
        Err(error) => Err(error.to_string()),
    };
    if let Err(error) = result {
        tracing::warn!(
            %error,
            "laravel-rust-workos: couldn't revoke the WorkOS session of a refused sign-in"
        );
    }
}
