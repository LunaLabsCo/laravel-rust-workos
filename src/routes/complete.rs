//! The tail every successful sign-in shares: the AuthKit callback today, and each custom sign-in
//! grant (`signin` feature).

use laravel::http::Request;
use laravel::session::Session;
use workos::AuthenticateResponse;

use crate::claims::Claims;
use crate::error::ResultExt;
use crate::events::SignedIn;
use crate::session::laravel::SessionLogin;
use crate::session::{SESSION_KEY, TokenSet};
use crate::store::Profile;

/// Signs in the user WorkOS just authenticated:
///
/// 1. reads the claims from the access token (it comes straight from WorkOS's API, over TLS, for
///    our API key: like PHP, no JWKS round trip; the session middleware verifies it after);
/// 2. syncs the [`Profile`] into the store, dispatches `UserRegistered` for a new user, and logs
///    the session guard in, which regenerates the session ID ([`SessionLogin::sign_in`]);
/// 3. stores the [`TokenSet`] in the session, after the regenerate (PHP stores them after too);
/// 4. dispatches [`SignedIn`].
///
/// The caller picks the redirect: the callback's previous URL, or a sign-in route's
/// `Redirect::intended`.
pub(crate) async fn complete_sign_in(
    request: Request,
    session: &Session,
    response: AuthenticateResponse,
) -> laravel::Result<()> {
    let claims = Claims::decode_unverified(response.access_token.expose()).into_laravel()?;
    let tokens = TokenSet::new(response.access_token, response.refresh_token)
        .with_impersonator(response.impersonator);
    let organization_id = response.organization_id.or_else(|| claims.org_id.clone());
    let profile = Profile::from(response.user);

    let login = laravel::resolve::<SessionLogin>().await?;
    let (parts, _body) = request.into_http().into_parts();
    let user = login.sign_in(&parts, &profile).await?;
    session.put(SESSION_KEY, &tokens);

    laravel::event::dispatch(SignedIn {
        workos_id: profile.workos_id.clone(),
        user_id: Some(user.user_id),
        session_id: claims.sid,
        organization_id,
    })
    .await?;
    Ok(())
}
