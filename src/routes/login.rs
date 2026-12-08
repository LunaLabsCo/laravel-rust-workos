use laravel::http::{Request, Response};
use workos::helpers::authkit::{AuthKitAuthorizationUrlParams, AuthKitPkceAuthorizationUrl};

use crate::client::Workos;
use crate::config::WorkosConfig;
use crate::error::{Error, ResultExt};

/// `GET {prefix}/login`: stores a [`LoginState`](crate::session::LoginState) (random state, PKCE
/// verifier, and where to return: the intended URL, else the previous URL, unless it can't be a
/// page the user meant) and redirects to AuthKit (`provider=authkit`), or returns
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
    let origin = request.origin();
    let previous_url = return_url(
        session.get::<String>(INTENDED_KEY).as_deref(),
        session.previous_url().as_deref(),
        &origin,
        &config,
    );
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

/// The session key of the page a guest tried to visit before `Authenticate` sent them to log in
/// (Laravel's `url.intended`, which `Redirect::intended` reads). The framework keeps the constant
/// crate-private, so we name the key here (UPSTREAM FW-16).
#[cfg(feature = "session-laravel")]
pub(crate) const INTENDED_KEY: &str = "url.intended";

/// Where the callback returns to: the page a guest tried to visit before `Authenticate` sent them
/// to log in (Laravel's intended URL), else the page before the login (PHP's `URL::previous()`).
/// Each must pass [`landing_page`]; `None` lands on `WORKOS_HOME`.
///
/// The intended URL is read, not pulled, so a reload of the login page keeps it; the callback
/// forgets it once a sign-in uses it, like `Redirect::intended`.
#[cfg(feature = "session-laravel")]
fn return_url(
    intended: Option<&str>,
    previous: Option<&str>,
    origin: &str,
    config: &WorkosConfig,
) -> Option<String> {
    intended
        .and_then(|url| landing_page(url, origin, config))
        .or_else(|| previous.and_then(|url| landing_page(url, origin, config)))
}

/// File extensions of requests that are never a page the user meant to be on: assets and data
/// that a browser or a tool fetches in the background.
const NOT_A_PAGE: &[&str] = &[
    "json",
    "js",
    "mjs",
    "css",
    "map",
    "ico",
    "png",
    "jpg",
    "jpeg",
    "gif",
    "svg",
    "webp",
    "avif",
    "woff",
    "woff2",
    "ttf",
    "txt",
    "xml",
    "webmanifest",
];

/// `url` if the callback may land on it, else `None` (so it lands on `WORKOS_HOME`).
///
/// The session records any `GET` to a matched route as the previous URL, the app's fallback route
/// included, so it is often a request the user never saw. We skip:
/// - Another origin (open redirect), and the app root (PHP sends that to the default too).
/// - Our own routes (`{prefix}/login`, `{prefix}/callback`, `{prefix}/logout`): a reload of the
///   login page records the login page itself, which would loop. Only those paths: the app's own
///   pages may sit under our prefix too (such as `/workos/admin`), and they are where it lands.
/// - `/login`, the conventional path of an app's own login page (the framework doesn't expose the
///   marked page; UPSTREAM FW-16).
/// - Anything under `/.well-known/`, such as Chrome DevTools'
///   `/.well-known/appspecific/com.chrome.devtools.json`.
/// - A last path segment with an asset or data extension ([`NOT_A_PAGE`]), such as
///   `/favicon.ico` or `/app.js.map`. A dot elsewhere (`/users/jane.doe`) is fine.
fn landing_page(url: &str, origin: &str, config: &WorkosConfig) -> Option<String> {
    let url = super::same_origin(url, origin)?;
    let path = super::path_of(&url);
    let trimmed = path.trim_end_matches('/');
    let ours = ["/login", "/callback", "/logout"]
        .iter()
        .any(|route| trimmed == config.path(route));
    let login = trimmed == "/login";
    let well_known = path.starts_with("/.well-known/");
    let asset = path
        .rsplit('/')
        .next()
        .and_then(|segment| segment.rsplit_once('.'))
        .is_some_and(|(_, extension)| {
            NOT_A_PAGE
                .iter()
                .any(|known| extension.eq_ignore_ascii_case(known))
        });
    (path != "/" && !ours && !login && !well_known && !asset).then_some(url)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn landing_page_skips_other_origins_the_root_and_our_routes() {
        let config = WorkosConfig::default();
        let origin = "https://app.test";
        let previous = |url: &str| landing_page(url, origin, &config);
        assert_eq!(
            previous("https://app.test/projects/1?tab=a").as_deref(),
            Some("https://app.test/projects/1?tab=a")
        );
        assert_eq!(previous("/projects").as_deref(), Some("/projects"));
        assert_eq!(previous("https://app.test/"), None);
        assert_eq!(previous("https://app.test"), None);
        assert_eq!(previous("https://app.test/workos/login"), None);
        assert_eq!(previous("https://app.test/workos/login/"), None);
        assert_eq!(previous("https://app.test/workos/callback?code=x"), None);
        assert_eq!(previous("/workos/logout"), None);
        assert_eq!(previous("https://evil.test/projects"), None);
        // Only our routes count as ours, not the app's pages under the same prefix.
        assert_eq!(
            previous("https://app.test/workosx").as_deref(),
            Some("https://app.test/workosx")
        );
        for app_page in [
            "/workos/admin",
            "/workos/me?tab=a",
            "/workos",
            "/workos/login/help",
        ] {
            assert_eq!(previous(app_page).as_deref(), Some(app_page), "{app_page}");
        }
    }

    #[test]
    fn landing_page_skips_requests_the_user_never_saw() {
        let config = WorkosConfig::default();
        let origin = "http://localhost:8000";
        let landing = |url: &str| landing_page(url, origin, &config);
        for junk in [
            "http://localhost:8000/.well-known/appspecific/com.chrome.devtools.json",
            "/.well-known/security.txt",
            "/favicon.ico",
            "/build/assets/app-4f2c.js",
            "/build/assets/app.js.map",
            "/build/assets/app.CSS",
            "/manifest.webmanifest",
            "/api/data.json?page=2",
            "/login",
            "/login/",
            "http://localhost:8000/login?redirect=x",
        ] {
            assert_eq!(landing(junk), None, "{junk}");
        }
        for page in [
            "/users/jane.doe",
            "/v1.2/notes",
            "/projects?file=report.json",
            "/projects#logo.png",
            "/login-help",
            "/admin/login",
        ] {
            assert_eq!(landing(page).as_deref(), Some(page), "{page}");
        }
    }

    #[cfg(feature = "session-laravel")]
    #[test]
    fn the_intended_url_wins_over_the_previous_url() {
        let config = WorkosConfig::default();
        let origin = "http://localhost";
        let url = |intended, previous| return_url(intended, previous, origin, &config);
        assert_eq!(
            url(Some("http://localhost/dashboard"), Some("/projects")).as_deref(),
            Some("http://localhost/dashboard")
        );
        // A junk intended URL falls back to the previous one.
        assert_eq!(
            url(Some("/favicon.ico"), Some("/projects")).as_deref(),
            Some("/projects")
        );
        assert_eq!(url(None, Some("/projects")).as_deref(), Some("/projects"));
        assert_eq!(url(None, Some("/.well-known/x.json")), None);
        assert_eq!(url(None, None), None);
    }
}
