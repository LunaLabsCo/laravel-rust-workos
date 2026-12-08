//! Our routes. Every handler is `pub`, so the app can link to them:
//! `url::route(laravel_workos::routes::login, ())`.
//!
//! | Method | Path (default prefix) | Handler |
//! | --- | --- | --- |
//! | GET | `/workos/login` | [`login`]; `with_workos` marks it as the login page (see [`RoutesConfig::mark_login_page`](crate::config::RoutesConfig::mark_login_page)) |
//! | GET | `/workos/callback` | [`callback`] |
//! | POST | `/workos/logout` | [`logout`] |
//! | POST | `/workos/forgot-password` | [`send_reset_link`] (`signin`) |
//! | POST | `/workos/reset-password` | [`reset_password`] (`signin`) |
//! | POST | `/workos/organization` | [`select_organization`] (`signin` feature) |
//! | POST | `/workos/two-factor-challenge` | [`two_factor_challenge`] (`signin` feature) |
//! | POST | `/workos/radar-challenge` | [`radar_challenge`] (`signin` feature) |
//! | POST | `/workos/register` | [`sign_up`] (`signin`, off by default) |
//!
//! With the `signin` feature, the custom sign-in routes (`POST {prefix}/login`, the code steps,
//! `DELETE {prefix}/pending`, …) sit under `WORKOS_SIGNIN_PREFIX` (default: the same prefix);
//! `WORKOS_SIGNIN_ROUTES=false` turns them off.
//!
//! In session-laravel they sit in the `web` group; in session-sealed they have no group.
//! `WORKOS_ROUTES=false` registers none of them. There is no organization-switch route in v0.1 (Q5).
//!
//! The handlers aren't generic over the store: the provider registers a type-erased login hook
//! for its `S`, which the callback and logout resolve from the container.
//!
//! Redirects to WorkOS (login, logout) and back to the app (callback) follow PHP: an Inertia
//! request (`X-Inertia` header) gets `409` with `X-Inertia-Location`, so the client does a full page
//! visit; anything else gets a `302`.

// A sealed-only build stubs the handlers until S3 (v0.3), which leaves the shared helpers unused.
#![cfg_attr(not(feature = "session-laravel"), allow(dead_code, unused_variables))]

use laravel::http::{IntoResponse, Redirect, Request, Response, StatusCode};
use laravel::routing::Routing;

use crate::config::WorkosConfig;

// W6 (v0.2): not implemented, not routed and not public in 0.1.
mod account;
mod callback;
#[cfg(feature = "session-laravel")]
pub(crate) mod complete;
pub(crate) mod login;
mod logout;
#[cfg(feature = "signin")]
mod signin;

pub use self::callback::callback;
#[cfg(feature = "signin")]
pub(crate) use self::login::INTENDED_KEY;
pub use self::login::login;
pub use self::logout::logout;
#[cfg(feature = "signin")]
#[cfg_attr(docsrs, doc(cfg(feature = "signin")))]
pub use self::signin::radar_challenge;
#[cfg(feature = "signin")]
#[cfg_attr(docsrs, doc(cfg(feature = "signin")))]
pub use self::signin::two_factor_challenge;
#[cfg(feature = "signin")]
#[cfg_attr(docsrs, doc(cfg(feature = "signin")))]
pub use self::signin::{
    forget_pending, password_login, resend_verification, reset_password, select_organization,
    send_magic_code, send_reset_link, sign_up, verify_email, verify_magic_code,
};

/// Registers our routes on `routing`, under `config.routes.prefix`, unless `config.routes.enabled`
/// is false: `GET login`, `GET callback` and `POST logout`.
///
/// With `session-laravel` they go in the `web` group (they need the session, and logout gets
/// CSRF protection); in a sealed-only build they have no group. The provider calls this; call it
/// yourself only when you add our handlers without the provider.
pub fn register(routing: &mut Routing, config: &WorkosConfig) {
    if !config.routes.enabled {
        return;
    }
    let prefix = config.routes.prefix.clone();
    #[cfg(feature = "signin")]
    let config = config.clone();
    let routes = move |router: &mut laravel::routing::Router| {
        router.prefix(&prefix).group(|router| {
            router.get("/login", login);
            router.get("/callback", callback);
            router.post("/logout", logout);
        });
        #[cfg(feature = "signin")]
        signin::register(router, &config);
    };
    #[cfg(feature = "session-laravel")]
    routing.web(routes);
    #[cfg(not(feature = "session-laravel"))]
    routing.routes(routes);
}

/// The `workos` config section, or the defaults when no provider set it.
pub(crate) fn config() -> WorkosConfig {
    laravel::config()
        .get::<WorkosConfig>()
        .cloned()
        .unwrap_or_default()
}

/// A redirect that also works for Inertia: `409` + `X-Inertia-Location` for an Inertia request
/// (like PHP's `Inertia::location`), a `302` otherwise. For URLs outside the app, such as AuthKit.
pub(crate) fn redirect(request_is_inertia: bool, to: &str) -> laravel::Result<Response> {
    if request_is_inertia {
        let mut response = Response::new("").with_status(StatusCode::CONFLICT);
        let value = laravel::http::HeaderValue::from_str(to)
            .map_err(|error| laravel::Error::new(StatusCode::INTERNAL_SERVER_ERROR, error))?;
        response.headers_mut().insert("x-inertia-location", value);
        return Ok(response);
    }
    Ok(Redirect::to(to).into_response())
}

/// Whether the request came from Inertia's client.
pub(crate) fn is_inertia(request: &Request) -> bool {
    request.header("x-inertia").is_some()
}

/// The decoded value of query parameter `key` (the first one, if repeated).
fn query(request: &Request, key: &str) -> Option<String> {
    let query = request.uri().query()?;
    url::form_urlencoded::parse(query.as_bytes())
        .find(|(name, _)| name == key)
        .map(|(_, value)| value.into_owned())
}

/// `url` if it is a path on this app or an absolute URL with the request's origin (scheme, host
/// and port), else `None`. Protocol-relative (`//host`) and backslash tricks are refused.
pub(crate) fn same_origin(url: &str, origin: &str) -> Option<String> {
    if url.contains('\\') || url.chars().any(char::is_control) {
        return None;
    }
    if url.starts_with('/') {
        return (!url.starts_with("//")).then(|| url.to_owned());
    }
    let parsed = url::Url::parse(url).ok()?;
    let origin = url::Url::parse(origin).ok()?;
    (parsed.origin() == origin.origin()).then(|| url.to_owned())
}

/// The path of a same-origin URL, for comparing against our routes and the app root.
fn path_of(url: &str) -> String {
    if url.starts_with('/') {
        return url.split(['?', '#']).next().unwrap_or("/").to_owned();
    }
    url::Url::parse(url).map_or_else(|_| url.to_owned(), |url| url.path().to_owned())
}

/// Compares two strings in constant time (for the OAuth `state`).
fn constant_time_eq(a: &str, b: &str) -> bool {
    let (a, b) = (a.as_bytes(), b.as_bytes());
    if a.len() != b.len() {
        return false;
    }
    a.iter().zip(b).fold(0u8, |diff, (x, y)| diff | (x ^ y)) == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn same_origin_accepts_paths_and_matching_urls_only() {
        let origin = "https://app.test";
        assert_eq!(
            same_origin("/dashboard?a=1", origin).as_deref(),
            Some("/dashboard?a=1")
        );
        assert_eq!(
            same_origin("https://app.test/x", origin).as_deref(),
            Some("https://app.test/x")
        );
        for bad in [
            "//evil.test/x",
            "https://evil.test/x",
            "http://app.test/x",
            "https://app.test:8443/x",
            "/\\evil.test",
            "javascript:alert(1)",
            "dashboard",
            "",
        ] {
            assert_eq!(same_origin(bad, origin), None, "{bad:?}");
        }
    }

    #[test]
    fn path_of_strips_the_query_and_origin() {
        assert_eq!(path_of("/workos/login?x=1"), "/workos/login");
        assert_eq!(
            path_of("https://app.test/workos/login?x=1"),
            "/workos/login"
        );
        assert_eq!(path_of("https://app.test"), "/");
    }

    #[test]
    fn constant_time_eq_compares_whole_strings() {
        assert!(constant_time_eq("abc", "abc"));
        assert!(!constant_time_eq("abc", "abd"));
        assert!(!constant_time_eq("abc", "ab"));
        assert!(!constant_time_eq("", "a"));
        assert!(constant_time_eq("", ""));
    }
}
