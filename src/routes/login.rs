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
///
/// With the `signin` feature it also takes the app's own sign-in buttons, as an allow-list
/// ([`SigninConfig`](crate::config::SigninConfig)); anything not allowed is a `404`:
/// - `?provider=GoogleOAuth`: a provider from `WORKOS_SIGNIN_PROVIDERS` (default `authkit` only).
///   No `provider` means `authkit`.
/// - `?connection_id=conn_…`: a direct SSO connection, only with `WORKOS_SIGNIN_SSO=true`.
/// - `?organization_id=org_…`: through AuthKit when `authkit` is allowed (as without the
///   feature), else the organization's SSO directly, only with `WORKOS_SIGNIN_SSO=true`.
///
/// WorkOS gets exactly one of them: `provider`, else `connection_id`, else `organization_id`.
/// With `WORKOS_SIGNIN_INVITATIONS=true`, `?invitation_token=` passes through too, so AuthKit or
/// the provider accepts the invitation at sign-in.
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

    let session = request.extension::<Session>().cloned().ok_or_else(|| {
        laravel::Error::msg(
            "the WorkOS login route needs a session: register it in the `web` group",
        )
    })?;
    let config = super::config();
    let hint = |key: &str| super::query(&request, key).filter(|value| !value.is_empty());
    #[cfg_attr(not(feature = "signin"), allow(unused_mut))]
    let mut authorize = Authorize::from_query(&hint, &config)?;
    #[cfg(feature = "signin")]
    {
        authorize.invitation =
            carried_invitation(&request, authorize.invitation_token.as_deref()).await;
    }
    let origin = request.origin();
    let previous_url = return_url(
        session.get::<String>(INTENDED_KEY).as_deref(),
        session.previous_url().as_deref(),
        &origin,
        &config,
    );
    let url = start(&session, &config, authorize, previous_url).await?;
    super::redirect(super::is_inertia(&request), &url)
}

/// What to send WorkOS's authorization endpoint: one connection selector (`provider`, else
/// `connection_id`, else `organization_id`) and the hints.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Authorize {
    pub(crate) provider: Option<String>,
    pub(crate) connection_id: Option<String>,
    pub(crate) organization_id: Option<String>,
    pub(crate) screen_hint: Option<String>,
    pub(crate) domain_hint: Option<String>,
    pub(crate) login_hint: Option<String>,
    /// A WorkOS invitation to accept (`signin` with `WORKOS_SIGNIN_INVITATIONS`). The SDK's PKCE
    /// helper has no such field, so it is appended to the URL.
    pub(crate) invitation_token: Option<String>,
    /// The invitation behind `invitation_token`, looked up for the callback's
    /// [`InvitationAccepted`](crate::signin::InvitationAccepted).
    #[cfg(feature = "signin")]
    pub(crate) invitation: Option<crate::signin::Invitation>,
}

impl Authorize {
    /// From `GET {prefix}/login`'s query (`hint` returns a non-empty parameter).
    ///
    /// Like PHP: `provider=authkit`, the hints (`screen_hint`, `domain_hint`, `login_hint`) and
    /// `organization_id`. Nothing else from the query reaches WorkOS.
    #[cfg(not(feature = "signin"))]
    #[allow(
        clippy::unnecessary_wraps,
        reason = "the same signature as the `signin` build's, which can refuse"
    )]
    fn from_query(
        hint: &dyn Fn(&str) -> Option<String>,
        _config: &WorkosConfig,
    ) -> laravel::Result<Self> {
        Ok(Self {
            provider: Some(AUTHKIT.to_owned()),
            organization_id: hint("organization_id"),
            ..Self::hints(hint)
        })
    }

    /// From `GET {prefix}/login`'s query, through the `signin` allow-list: a `404` for a
    /// `provider` not in `WORKOS_SIGNIN_PROVIDERS`, or direct SSO without `WORKOS_SIGNIN_SSO`.
    #[cfg(feature = "signin")]
    fn from_query(
        hint: &dyn Fn(&str) -> Option<String>,
        config: &WorkosConfig,
    ) -> laravel::Result<Self> {
        let mut authorize =
            Self::allowed(hint, &config.signin).ok_or_else(|| laravel::abort(404))?;
        if config.signin.invitations {
            authorize.invitation_token = hint("invitation_token");
        }
        Ok(authorize)
    }

    #[cfg(feature = "signin")]
    fn allowed(
        hint: &dyn Fn(&str) -> Option<String>,
        signin: &crate::config::SigninConfig,
    ) -> Option<Self> {
        let allows = |provider: &str| signin.providers.iter().any(|p| p == provider);
        let hints = Self::hints(hint);
        if let Some(provider) = hint("provider") {
            if !allows(&provider) {
                return None;
            }
            // AuthKit can be scoped to an organization; a direct provider can't.
            let organization_id = (provider == AUTHKIT)
                .then(|| hint("organization_id"))
                .flatten();
            return Some(Self {
                provider: Some(provider),
                organization_id,
                ..hints
            });
        }
        if let Some(connection_id) = hint("connection_id") {
            return signin.sso.then_some(Self {
                connection_id: Some(connection_id),
                ..hints
            });
        }
        if allows(AUTHKIT) {
            return Some(Self {
                provider: Some(AUTHKIT.to_owned()),
                organization_id: hint("organization_id"),
                ..hints
            });
        }
        // Without AuthKit, an organization signs in through its own SSO.
        let organization_id = hint("organization_id")?;
        signin.sso.then_some(Self {
            organization_id: Some(organization_id),
            ..hints
        })
    }

    fn hints(hint: &dyn Fn(&str) -> Option<String>) -> Self {
        Self {
            screen_hint: hint("screen_hint"),
            domain_hint: hint("domain_hint"),
            login_hint: hint("login_hint"),
            ..Self::default()
        }
    }

    /// A direct SSO sign-in through `connection_id`, such as the one WorkOS names in
    /// `sso_required`. Not subject to the allow-list: the ID comes from WorkOS, not the visitor.
    #[cfg(feature = "signin")]
    pub(crate) fn connection(connection_id: String, login_hint: Option<String>) -> Self {
        Self {
            connection_id: Some(connection_id),
            login_hint,
            ..Self::default()
        }
    }
}

/// `provider=authkit`: WorkOS's hosted sign-in.
const AUTHKIT: &str = "authkit";

/// Starts a sign-in through WorkOS's authorization endpoint: builds the URL with PKCE for
/// `WORKOS_REDIRECT_URL`, stores the [`LoginState`](crate::session::LoginState) (state, verifier,
/// and `previous_url`, where the callback lands), and returns the URL to redirect to.
#[cfg(feature = "session-laravel")]
pub(crate) async fn start(
    session: &laravel::session::Session,
    config: &WorkosConfig,
    #[cfg_attr(not(feature = "signin"), allow(unused_mut))] mut authorize: Authorize,
    previous_url: Option<String>,
) -> laravel::Result<String> {
    use crate::session::{LOGIN_STATE_KEY, LoginState};

    let workos = laravel::resolve::<Workos>().await?;
    #[cfg(feature = "signin")]
    let invitation = authorize.invitation.take();
    let pkce = authorization_url(config, &workos, authorize)?;
    session.put(
        LOGIN_STATE_KEY,
        LoginState {
            state: pkce.state,
            code_verifier: pkce.code_verifier.into(),
            previous_url,
            #[cfg(feature = "signin")]
            invitation,
        },
    );
    Ok(pkce.url)
}

/// The pending invitation behind the login's `invitation_token`, for the callback's
/// [`InvitationAccepted`](crate::signin::InvitationAccepted). The lookup is a WorkOS call a guest
/// can trigger, so it is limited to six a minute per IP; over that, nothing is looked up. A token
/// that isn't looked up, or doesn't look up (unknown, no longer pending, WorkOS failing), still
/// goes to WorkOS, as without the lookup: AuthKit or the provider decides, and the callback
/// dispatches nothing for it.
#[cfg(all(feature = "session-laravel", feature = "signin"))]
async fn carried_invitation(
    request: &Request,
    token: Option<&str>,
) -> Option<crate::signin::Invitation> {
    use laravel::rate_limit::{self, Limit};

    let token = token?;
    let key = format!("workos:invitation:{}", request.ip());
    if !matches!(
        rate_limit::attempt(&key, Limit::per_minute(6)).await,
        Ok(Ok(_))
    ) {
        tracing::debug!(
            "too many invitation lookups from this IP; the token goes to WorkOS unchecked"
        );
        return None;
    }
    match crate::signin::invitation(token).await {
        Ok(invitation) => Some(invitation),
        Err(crate::signin::SignInError::InvalidInvitation) => {
            tracing::debug!("the login's invitation_token isn't a pending invitation");
            None
        }
        Err(error) => {
            tracing::warn!(%error, "the login's invitation_token couldn't be looked up; it goes to WorkOS unchecked");
            None
        }
    }
}

/// The authorization URL with PKCE, and its verifier and state.
fn authorization_url(
    config: &WorkosConfig,
    workos: &Workos,
    authorize: Authorize,
) -> laravel::Result<AuthKitPkceAuthorizationUrl> {
    let params = AuthKitAuthorizationUrlParams {
        redirect_uri: config.credentials().into_laravel()?.redirect_url.to_owned(),
        provider: authorize.provider,
        connection_id: authorize.connection_id,
        organization_id: authorize.organization_id,
        screen_hint: authorize.screen_hint,
        domain_hint: authorize.domain_hint,
        login_hint: authorize.login_hint,
        ..AuthKitAuthorizationUrlParams::default()
    };
    let mut pkce = workos
        .client()
        .authkit()
        .pkce_authorization_url(params)
        .map_err(|error| Error::from(error).into_laravel())?;
    if let Some(token) = authorize.invitation_token {
        let mut url = url::Url::parse(&pkce.url)
            .map_err(|error| laravel::Error::msg(format!("the authorization URL: {error}")))?;
        url.query_pairs_mut()
            .append_pair("invitation_token", &token);
        pkce.url = url.into();
    }
    Ok(pkce)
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
