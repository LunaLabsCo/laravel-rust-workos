use laravel::http::{Request, Response};

/// `POST {prefix}/logout`: reads the session ID from the verified token (an expired token still
/// works), logs out locally (reading the tokens *before* `Auth::logout()`, which invalidates the
/// session; or expiring the sealed cookie), dispatches [`SignedOut`](crate::events::SignedOut), and
/// redirects to WorkOS's logout URL (Q17), which returns to `WORKOS_LOGOUT_REDIRECT`.
///
/// Without a WorkOS session (no tokens, or tokens that don't verify) it only logs out locally and
/// redirects to `WORKOS_LOGOUT_REDIRECT` or `/`, like PHP.
pub async fn logout(request: Request) -> laravel::Result<Response> {
    #[cfg(feature = "session-laravel")]
    {
        laravel_session(request).await
    }
    #[cfg(not(feature = "session-laravel"))]
    {
        todo!("S3: expire the sealed cookie")
    }
}

#[cfg(feature = "session-laravel")]
async fn laravel_session(request: Request) -> laravel::Result<Response> {
    use laravel::http::{IntoResponse, Redirect};
    use laravel::session::Session;
    use workos::resources::user_management::GetLogoutUrlParams;

    use crate::error::{Error, ResultExt};
    use crate::events::SignedOut;
    use crate::session::laravel::SessionLogin;
    use crate::session::{SESSION_KEY, TokenSet};
    use crate::verify::Verifier;

    let session = request.extension::<Session>().cloned().ok_or_else(|| {
        laravel::Error::msg(
            "the WorkOS logout route needs a session: register it in the `web` group",
        )
    })?;

    // Before the logout, which empties the session. PHP decodes the token with the JWKS and skips
    // the WorkOS logout when that fails; the verifier also accepts an expired (but genuine) token,
    // whose session WorkOS can still end.
    let claims = match session.get::<TokenSet>(SESSION_KEY) {
        Some(tokens) => {
            let verifier = laravel::resolve::<Verifier>().await?;
            verifier
                .verify(&tokens)
                .await
                .ok()
                .map(|verified| verified.claims)
        }
        None => None,
    };
    let inertia = super::is_inertia(&request);

    let login = laravel::resolve::<SessionLogin>().await?;
    let (parts, _body) = request.into_http().into_parts();
    // Logs the guard's user out and invalidates the session (new ID and CSRF token), which also
    // drops the tokens: PHP's `logout()` + `invalidate()` + `regenerateToken()`.
    login.sign_out(&parts).await?;

    let return_to = super::config().logout_redirect.map(|to| absolute_url(&to));
    let Some(claims) = claims else {
        return Ok(Redirect::to(return_to.unwrap_or_else(|| "/".to_owned())).into_response());
    };

    laravel::event::dispatch(SignedOut {
        workos_id: claims.sub,
        session_id: claims.sid.clone(),
    })
    .await?;

    let workos = laravel::resolve::<crate::client::Workos>().await?;
    let mut params = GetLogoutUrlParams::new(claims.sid);
    params.return_to = return_to;
    let url = workos
        .client()
        .user_management()
        .get_logout_url(params)
        .map_err(Error::from)
        .into_laravel()?;
    super::redirect(inertia, &url)
}

/// PHP's `url($redirectTo)`: WorkOS needs an absolute `return_to`.
#[cfg(feature = "session-laravel")]
fn absolute_url(to: &str) -> String {
    if to.contains("://") {
        to.to_owned()
    } else {
        laravel::url::to(to)
    }
}
