use laravel::http::{Request, Response};
use workos::helpers::authkit::{AuthKitAuthorizationUrlParams, AuthKitPkceAuthorizationUrl};

use crate::client::Workos;
use crate::config::WorkosConfig;
use crate::error::{Error, ResultExt};

/// `GET {prefix}/login`: stores a [`LoginState`](crate::session::LoginState) (random state, PKCE
/// verifier, same-origin previous URL) and redirects to AuthKit (`provider=authkit`), or returns
/// an Inertia location. Query parameters such as `screen_hint`, `organization_id` and
/// `login_hint` pass through.
pub async fn login(request: Request) -> laravel::Result<Response> {
    #[cfg(feature = "session-laravel")]
    {
        laravel_session(request).await
    }
    #[cfg(not(feature = "session-laravel"))]
    {
        todo!("S3: stash the login state in the sealed `wos-pending` cookie")
    }
}

#[cfg(feature = "session-laravel")]
async fn laravel_session(request: Request) -> laravel::Result<Response> {
    use laravel::session::Session;

    use crate::session::{LOGIN_STATE_KEY, LoginState};

    let session = request.extension::<Session>().cloned().ok_or_else(|| {
        laravel::Error::msg(
            "the WorkOS login route needs a session: register it in the `web` group",
        )
    })?;
    let config = super::config();
    let workos = laravel::resolve::<Workos>().await?;
    let pkce = authorization_url(&request, &config, &workos)?;
    let previous_url = session
        .previous_url()
        .and_then(|url| previous_url(&url, &request.origin(), &config));
    session.put(
        LOGIN_STATE_KEY,
        LoginState {
            state: pkce.state,
            code_verifier: pkce.code_verifier.into(),
            previous_url,
        },
    );
    super::redirect(super::is_inertia(&request), &pkce.url)
}

/// The AuthKit authorization URL with PKCE, and its verifier and state.
///
/// Like PHP, it sends `provider=authkit`, `WORKOS_REDIRECT_URL`, and the hints from the query
/// (`screen_hint`, `domain_hint`, `login_hint`), plus `organization_id`. Nothing else from the
/// query reaches WorkOS.
fn authorization_url(
    request: &Request,
    config: &WorkosConfig,
    workos: &Workos,
) -> laravel::Result<AuthKitPkceAuthorizationUrl> {
    let hint = |key: &str| super::query(request, key).filter(|value| !value.is_empty());
    let params = AuthKitAuthorizationUrlParams {
        redirect_uri: config.credentials().into_laravel()?.redirect_url.to_owned(),
        provider: Some("authkit".to_owned()),
        screen_hint: hint("screen_hint"),
        domain_hint: hint("domain_hint"),
        login_hint: hint("login_hint"),
        organization_id: hint("organization_id"),
        ..AuthKitAuthorizationUrlParams::default()
    };
    workos
        .client()
        .authkit()
        .pkce_authorization_url(params)
        .map_err(|error| Error::from(error).into_laravel())
}

/// Where the callback returns to: the page before the login, like PHP's `URL::previous()`.
///
/// `None` (so the callback lands on `WORKOS_HOME`) when it isn't on this app's origin, is the app
/// root (PHP sends that to the default too), or is one of our own routes: a reload of the login
/// page records the login page itself, which would loop.
fn previous_url(url: &str, origin: &str, config: &WorkosConfig) -> Option<String> {
    let url = super::same_origin(url, origin)?;
    let path = super::path_of(&url);
    let prefix = config.routes.prefix.trim_end_matches('/');
    let ours = path == prefix || path.starts_with(&format!("{prefix}/"));
    (path != "/" && !ours).then_some(url)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn previous_url_skips_other_origins_the_root_and_our_routes() {
        let config = WorkosConfig::default();
        let origin = "https://app.test";
        let previous = |url: &str| previous_url(url, origin, &config);
        assert_eq!(
            previous("https://app.test/projects/1?tab=a").as_deref(),
            Some("https://app.test/projects/1?tab=a")
        );
        assert_eq!(previous("/projects").as_deref(), Some("/projects"));
        assert_eq!(previous("https://app.test/"), None);
        assert_eq!(previous("https://app.test"), None);
        assert_eq!(previous("https://app.test/workos/login"), None);
        assert_eq!(previous("https://app.test/workos/callback?code=x"), None);
        assert_eq!(previous("https://evil.test/projects"), None);
        // Only the exact prefix segment counts as ours.
        assert_eq!(
            previous("https://app.test/workosx").as_deref(),
            Some("https://app.test/workosx")
        );
    }
}
