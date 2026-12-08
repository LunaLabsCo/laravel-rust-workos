//! The `workos` config section: read from `WORKOS_*` env vars, overridable in `with_config`.
//!
//! The provider sets the section in [`ServiceProvider::config`](laravel::foundation::ServiceProvider::config),
//! so an app can change any field afterwards:
//!
//! ```no_run
//! # fn app() -> laravel::Application {
//! laravel::Application::configure()
//!     .with_config(|config, _| {
//!         config.section_mut::<laravel_workos::WorkosConfig>().home = "/projects".into();
//!     })
//! #   .create()
//! # }
//! ```
//!
//! | Env var | Field | Default |
//! | --- | --- | --- |
//! | `WORKOS_CLIENT_ID` | `client_id` | required at first use |
//! | `WORKOS_API_KEY` | `api_key` | required at first use |
//! | `WORKOS_REDIRECT_URL` | `redirect_url` | required at first use |
//! | `WORKOS_BASE_URL` | `base_url` | `https://api.workos.com` |
//! | `WORKOS_ROUTES` | `routes.enabled` | `true` |
//! | `WORKOS_PREFIX` | `routes.prefix` | `/workos` |
//! | `WORKOS_MARK_LOGIN_PAGE` | `routes.mark_login_page` | `true` |
//! | `WORKOS_HOME` | `home` | `/` |
//! | `WORKOS_LOGOUT_REDIRECT` | `logout_redirect` | none (WorkOS uses the dashboard's default) |
//! | `WORKOS_USER_CACHE_TTL` | `user_cache_ttl` (seconds) | `300` |
//! | `WORKOS_REFRESH_OUTAGE` | `refresh_outage`: `logout` or `keep` | `logout` (PHP) |
//! | `WORKOS_LOGOUT` | `logout`: `redirect` or `revoke` | `redirect` (PHP) |
//! | `WORKOS_WEBHOOK_SECRET` | `webhooks.secret` | none |
//! | `WORKOS_WEBHOOK_PATH` | `webhooks.path` | `/webhooks/workos` |
//! | `WORKOS_SYNC_DELETE` | `webhooks.delete_users` | `false` |
//! | `WORKOS_COOKIE_PASSWORD` | `cookie.password` | none |
//! | `WORKOS_COOKIE_PREVIOUS_PASSWORDS` | `cookie.previous_passwords` (comma-separated) | empty |
//! | `WORKOS_COOKIE_NAME` | `cookie.name` | `wos-session` |
//!
//! Like the PHP package, missing credentials are reported when they are first needed
//! ([`WorkosConfig::credentials`]), so an app (or its tests) can boot without `WORKOS_*` set.
//! Values that are set but malformed fail at boot ([`WorkosConfig::validate`]).

use std::fmt;
use std::time::Duration;

use laravel::config::Env;

use crate::error::ConfigError;
#[cfg(feature = "signin")]
#[cfg_attr(docsrs, doc(cfg(feature = "signin")))]
pub use crate::signin::config::{Emails, Messages, Pages, SigninConfig};

/// The default WorkOS API base URL (PHP: `services.workos.base_url`).
pub const DEFAULT_BASE_URL: &str = "https://api.workos.com";

/// The default route prefix.
pub const DEFAULT_PREFIX: &str = "/workos";

/// The default sealed-session cookie name.
pub const DEFAULT_COOKIE_NAME: &str = "wos-session";

/// The cookie that carries the sealed pending-login state (state, PKCE verifier, previous URL)
/// in `session-sealed` mode.
pub const PENDING_COOKIE_NAME: &str = "wos-pending";

/// The default webhook path. It sits outside every middleware group.
pub const DEFAULT_WEBHOOK_PATH: &str = "/webhooks/workos";

/// The `workos` config section.
#[derive(Clone)]
#[non_exhaustive]
pub struct WorkosConfig {
    /// `WORKOS_CLIENT_ID`, such as `client_01H…`.
    pub client_id: String,
    /// `WORKOS_API_KEY`, such as `sk_test_…`. Redacted in `Debug`.
    pub api_key: String,
    /// `WORKOS_REDIRECT_URL`: the absolute URL of our callback route, as registered in the WorkOS dashboard.
    pub redirect_url: String,
    /// `WORKOS_BASE_URL`.
    pub base_url: String,
    /// Our routes.
    pub routes: RoutesConfig,
    /// Where the callback lands when there is no previous URL (`WORKOS_HOME`).
    pub home: String,
    /// The `return_to` passed to WorkOS's logout URL (`WORKOS_LOGOUT_REDIRECT`). `None` lets WorkOS
    /// use the default from the dashboard.
    pub logout_redirect: Option<String>,
    /// How long `WorkosApiStore` caches a user before asking the API again.
    pub user_cache_ttl: Duration,
    /// What the session middleware does when WorkOS is down during a refresh
    /// (`WORKOS_REFRESH_OUTAGE`).
    pub refresh_outage: RefreshOutage,
    /// How `POST {prefix}/logout` ends the WorkOS session (`WORKOS_LOGOUT`).
    pub logout: LogoutMode,
    /// The webhook route and sync (`webhooks` feature).
    pub webhooks: WebhooksConfig,
    /// The sealed cookie (`session-sealed` feature).
    pub cookie: CookieConfig,
    /// Your own sign-in screens (`signin` feature): see [`SigninConfig`].
    #[cfg(feature = "signin")]
    #[cfg_attr(docsrs, doc(cfg(feature = "signin")))]
    pub signin: SigninConfig,
    /// Env values that didn't parse, reported by [`validate`](Self::validate).
    invalid: Vec<ConfigError>,
}

/// What the session middleware does when a refresh fails because WorkOS is down: it answered
/// `5xx` or `429`, timed out, or couldn't be reached (`WORKOS_REFRESH_OUTAGE`).
///
/// A refresh token WorkOS rejects (`invalid_grant`: revoked, or already used) logs the user out
/// either way.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub enum RefreshOutage {
    /// `logout` (default): log the user out, like PHP (Q15).
    #[default]
    Logout,
    /// `keep`: keep the session and its tokens, and answer `503` for this request. The next
    /// request tries the refresh again.
    Keep,
}

impl RefreshOutage {
    fn parse(value: &str) -> Option<Self> {
        match value.to_ascii_lowercase().as_str() {
            "logout" => Some(Self::Logout),
            "keep" => Some(Self::Keep),
            _ => None,
        }
    }
}

/// How `POST {prefix}/logout` ends the WorkOS session (`WORKOS_LOGOUT`).
///
/// Either way the local session is logged out first and [`SignedOut`](crate::events::SignedOut)
/// is dispatched.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub enum LogoutMode {
    /// `redirect` (default): redirect the browser to WorkOS's logout URL, which ends the session
    /// and returns to `WORKOS_LOGOUT_REDIRECT`, like PHP.
    #[default]
    Redirect,
    /// `revoke`: revoke the session with an API call and redirect straight to
    /// `WORKOS_LOGOUT_REDIRECT` (or `/`), so the browser never visits WorkOS's domain. For apps
    /// with their own sign-in screens. If WorkOS can't be reached, the local logout still
    /// happens and the failure is logged.
    Revoke,
}

impl LogoutMode {
    fn parse(value: &str) -> Option<Self> {
        match value.to_ascii_lowercase().as_str() {
            "redirect" => Some(Self::Redirect),
            "revoke" => Some(Self::Revoke),
            _ => None,
        }
    }
}

/// Our routes: login, callback, logout.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct RoutesConfig {
    /// `WORKOS_ROUTES=false` registers none of our routes.
    pub enabled: bool,
    /// The route prefix (`WORKOS_PREFIX`), such as `/workos`. Starts with `/`, no trailing `/`.
    pub prefix: String,
    /// Mark our login route as the app's login page, so `Authenticate` sends guests to it
    /// (`WORKOS_MARK_LOGIN_PAGE`).
    ///
    /// Only the auth registration can mark a page, so this has an effect only with `with_workos`,
    /// `laravel_workos::auth` or [`auth::mark_login_page`](crate::auth::mark_login_page), and only
    /// when [`enabled`](Self::enabled). It does nothing in the provider-only setup, with
    /// `WORKOS_ROUTES=false`, or when the app already marked its own login page (the app's wins).
    /// Turn it off when the app marks its page in a `with_auth` after `with_workos`.
    pub mark_login_page: bool,
}

/// The webhook route and how webhook events change the user store.
#[derive(Clone)]
#[non_exhaustive]
pub struct WebhooksConfig {
    /// `WORKOS_WEBHOOK_SECRET`. The route answers 404 until it is set. Redacted in `Debug`.
    pub secret: Option<String>,
    /// `WORKOS_WEBHOOK_PATH`.
    pub path: String,
    /// `WORKOS_SYNC_DELETE`: whether `user.deleted` removes the local user.
    pub delete_users: bool,
}

/// The sealed-session cookie.
#[derive(Clone)]
#[non_exhaustive]
pub struct CookieConfig {
    /// `WORKOS_COOKIE_PASSWORD`: exactly 64 hex characters (32 bytes), as the WorkOS seal needs.
    /// Redacted in `Debug`.
    pub password: Option<String>,
    /// `WORKOS_COOKIE_PREVIOUS_PASSWORDS`: tried in order after `password`, for rotation.
    /// Redacted in `Debug`.
    pub previous_passwords: Vec<String>,
    /// `WORKOS_COOKIE_NAME`.
    pub name: String,
}

/// The credentials every WorkOS call needs, checked by [`WorkosConfig::credentials`].
#[derive(Clone, Copy)]
pub struct Credentials<'a> {
    /// `WORKOS_CLIENT_ID`.
    pub client_id: &'a str,
    /// `WORKOS_API_KEY`.
    pub api_key: &'a str,
    /// `WORKOS_REDIRECT_URL`.
    pub redirect_url: &'a str,
}

impl fmt::Debug for Credentials<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Credentials")
            .field("client_id", &self.client_id)
            .field("api_key", &Redacted(Some(self.api_key)))
            .field("redirect_url", &self.redirect_url)
            .finish()
    }
}

impl Default for WorkosConfig {
    fn default() -> Self {
        Self {
            client_id: String::new(),
            api_key: String::new(),
            redirect_url: String::new(),
            base_url: DEFAULT_BASE_URL.to_owned(),
            routes: RoutesConfig::default(),
            home: "/".to_owned(),
            logout_redirect: None,
            user_cache_ttl: Duration::from_secs(300),
            refresh_outage: RefreshOutage::Logout,
            logout: LogoutMode::Redirect,
            webhooks: WebhooksConfig::default(),
            #[cfg(feature = "signin")]
            signin: SigninConfig::default(),
            invalid: Vec::new(),
            cookie: CookieConfig::default(),
        }
    }
}

impl Default for RoutesConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            prefix: DEFAULT_PREFIX.to_owned(),
            mark_login_page: true,
        }
    }
}

impl Default for WebhooksConfig {
    fn default() -> Self {
        Self {
            secret: None,
            path: DEFAULT_WEBHOOK_PATH.to_owned(),
            delete_users: false,
        }
    }
}

impl Default for CookieConfig {
    fn default() -> Self {
        Self {
            password: None,
            previous_passwords: Vec::new(),
            name: DEFAULT_COOKIE_NAME.to_owned(),
        }
    }
}

impl WorkosConfig {
    /// Reads the section from the app's env. Unset vars keep their defaults; nothing is validated
    /// here (see [`validate`](Self::validate)).
    pub fn from_env(env: &Env) -> Self {
        Self::from_lookup(|key| env.get::<String>(key))
    }

    /// Reads the section from any key lookup, such as a map in a test.
    pub fn from_lookup(lookup: impl Fn(&str) -> Option<String>) -> Self {
        let get = |key: &str| {
            lookup(key)
                .map(|v| v.trim().to_owned())
                .filter(|v| !v.is_empty())
        };
        let flag = |key: &str, default: bool| {
            get(key).map_or(default, |v| parse_bool(&v).unwrap_or(default))
        };
        let mut config = Self::default();

        if let Some(v) = get("WORKOS_CLIENT_ID") {
            config.client_id = v;
        }
        if let Some(v) = get("WORKOS_API_KEY") {
            config.api_key = v;
        }
        if let Some(v) = get("WORKOS_REDIRECT_URL") {
            config.redirect_url = v;
        }
        if let Some(v) = get("WORKOS_BASE_URL") {
            config.base_url = v.trim_end_matches('/').to_owned();
        }
        config.routes.enabled = flag("WORKOS_ROUTES", true);
        if let Some(v) = get("WORKOS_PREFIX") {
            config.routes.prefix = normalize_prefix(&v);
        }
        config.routes.mark_login_page = flag("WORKOS_MARK_LOGIN_PAGE", true);
        if let Some(v) = get("WORKOS_HOME") {
            config.home = v;
        }
        config.logout_redirect = get("WORKOS_LOGOUT_REDIRECT");
        if let Some(secs) = get("WORKOS_USER_CACHE_TTL").and_then(|v| v.parse::<u64>().ok()) {
            config.user_cache_ttl = Duration::from_secs(secs);
        }
        if let Some(v) = get("WORKOS_REFRESH_OUTAGE") {
            match RefreshOutage::parse(&v) {
                Some(outage) => config.refresh_outage = outage,
                None => config.invalid.push(ConfigError::Invalid {
                    key: "WORKOS_REFRESH_OUTAGE",
                    reason: "must be `logout` or `keep`".into(),
                }),
            }
        }
        if let Some(v) = get("WORKOS_LOGOUT") {
            match LogoutMode::parse(&v) {
                Some(mode) => config.logout = mode,
                None => config.invalid.push(ConfigError::Invalid {
                    key: "WORKOS_LOGOUT",
                    reason: "must be `redirect` or `revoke`".into(),
                }),
            }
        }
        config.webhooks.secret = get("WORKOS_WEBHOOK_SECRET");
        if let Some(v) = get("WORKOS_WEBHOOK_PATH") {
            config.webhooks.path = normalize_prefix(&v);
        }
        config.webhooks.delete_users = flag("WORKOS_SYNC_DELETE", false);
        config.cookie.password = get("WORKOS_COOKIE_PASSWORD");
        config.cookie.previous_passwords = get("WORKOS_COOKIE_PREVIOUS_PASSWORDS")
            .map(|v| {
                v.split(',')
                    .map(str::trim)
                    .filter(|p| !p.is_empty())
                    .map(str::to_owned)
                    .collect()
            })
            .unwrap_or_default();
        if let Some(v) = get("WORKOS_COOKIE_NAME") {
            config.cookie.name = v;
        }
        #[cfg(feature = "signin")]
        {
            config.signin = SigninConfig::read(&get, &flag, &mut config.invalid);
        }

        config
    }

    /// Boot-time checks: every value that is set must be well formed. Missing credentials are
    /// not an error here; [`credentials`](Self::credentials) reports them at first use.
    pub fn validate(&self) -> Result<(), ConfigError> {
        if let Some(error) = self.invalid.first() {
            return Err(error.clone());
        }
        if !self.redirect_url.is_empty() {
            check_absolute_url("WORKOS_REDIRECT_URL", &self.redirect_url)?;
        }
        check_absolute_url("WORKOS_BASE_URL", &self.base_url)?;
        check_path("WORKOS_PREFIX", &self.routes.prefix)?;
        check_path("WORKOS_WEBHOOK_PATH", &self.webhooks.path)?;
        if !self.home.starts_with('/') {
            check_absolute_url("WORKOS_HOME", &self.home)?;
        }
        if let Some(password) = &self.cookie.password {
            check_cookie_password("WORKOS_COOKIE_PASSWORD", password)?;
        }
        for password in &self.cookie.previous_passwords {
            check_cookie_password("WORKOS_COOKIE_PREVIOUS_PASSWORDS", password)?;
        }
        if self.cookie.name.is_empty() || !self.cookie.name.bytes().all(is_cookie_name_byte) {
            return Err(ConfigError::Invalid {
                key: "WORKOS_COOKIE_NAME",
                reason: "must be a non-empty cookie name (letters, digits, `-`, `_`, `.`)".into(),
            });
        }
        #[cfg(feature = "signin")]
        self.signin.validate()?;
        Ok(())
    }

    /// The client ID, API key and redirect URL, or [`ConfigError::Missing`] naming the first one
    /// that is unset. PHP throws the same way when a value is first needed.
    pub fn credentials(&self) -> Result<Credentials<'_>, ConfigError> {
        if self.client_id.is_empty() {
            return Err(ConfigError::Missing("WORKOS_CLIENT_ID"));
        }
        if self.api_key.is_empty() {
            return Err(ConfigError::Missing("WORKOS_API_KEY"));
        }
        if self.redirect_url.is_empty() {
            return Err(ConfigError::Missing("WORKOS_REDIRECT_URL"));
        }
        Ok(Credentials {
            client_id: &self.client_id,
            api_key: &self.api_key,
            redirect_url: &self.redirect_url,
        })
    }

    /// The cookie password and then each previous password, in the order unsealing tries them.
    /// [`ConfigError::Missing`] when `WORKOS_COOKIE_PASSWORD` is unset.
    pub fn cookie_passwords(&self) -> Result<impl Iterator<Item = &str>, ConfigError> {
        let current = self
            .cookie
            .password
            .as_deref()
            .ok_or(ConfigError::Missing("WORKOS_COOKIE_PASSWORD"))?;
        Ok(std::iter::once(current)
            .chain(self.cookie.previous_passwords.iter().map(String::as_str)))
    }

    /// The webhook secret, or [`ConfigError::Missing`].
    pub fn webhook_secret(&self) -> Result<&str, ConfigError> {
        self.webhooks
            .secret
            .as_deref()
            .ok_or(ConfigError::Missing("WORKOS_WEBHOOK_SECRET"))
    }

    /// The sign-in routes' prefix: `WORKOS_SIGNIN_PREFIX`, else `WORKOS_PREFIX`.
    #[cfg(feature = "signin")]
    #[cfg_attr(docsrs, doc(cfg(feature = "signin")))]
    pub fn signin_prefix(&self) -> &str {
        self.signin.prefix.as_deref().unwrap_or(&self.routes.prefix)
    }

    /// The full path of a route under our prefix, such as `path("/login")` → `/workos/login`.
    pub fn path(&self, route: &str) -> String {
        let prefix = self.routes.prefix.trim_end_matches('/');
        format!("{prefix}{route}")
    }
}

impl fmt::Debug for WorkosConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut debug = f.debug_struct("WorkosConfig");
        debug
            .field("client_id", &self.client_id)
            .field(
                "api_key",
                &Redacted(Some(self.api_key.as_str()).filter(|k| !k.is_empty())),
            )
            .field("redirect_url", &self.redirect_url)
            .field("base_url", &self.base_url)
            .field("routes", &self.routes)
            .field("home", &self.home)
            .field("logout_redirect", &self.logout_redirect)
            .field("user_cache_ttl", &self.user_cache_ttl)
            .field("refresh_outage", &self.refresh_outage)
            .field("logout", &self.logout)
            .field("webhooks", &self.webhooks)
            .field("cookie", &self.cookie);
        #[cfg(feature = "signin")]
        debug.field("signin", &self.signin);
        debug.finish()
    }
}

impl fmt::Debug for WebhooksConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WebhooksConfig")
            .field("secret", &Redacted(self.secret.as_deref()))
            .field("path", &self.path)
            .field("delete_users", &self.delete_users)
            .finish()
    }
}

impl fmt::Debug for CookieConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CookieConfig")
            .field("password", &Redacted(self.password.as_deref()))
            .field(
                "previous_passwords",
                &format_args!("[{} redacted]", self.previous_passwords.len()),
            )
            .field("name", &self.name)
            .finish()
    }
}

/// `Some(<redacted>)` / `None` in `Debug` output.
struct Redacted<'a>(Option<&'a str>);

impl fmt::Debug for Redacted<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.0 {
            Some(_) => f.write_str("Some(<redacted>)"),
            None => f.write_str("None"),
        }
    }
}

fn parse_bool(value: &str) -> Option<bool> {
    match value.to_ascii_lowercase().as_str() {
        "1" | "true" | "yes" | "on" => Some(true),
        "0" | "false" | "no" | "off" => Some(false),
        _ => None,
    }
}

/// `workos/` → `/workos`; `/` stays `/`.
pub(crate) fn normalize_prefix(value: &str) -> String {
    let trimmed = value.trim_matches('/');
    if trimmed.is_empty() {
        "/".to_owned()
    } else {
        format!("/{trimmed}")
    }
}

pub(crate) fn check_absolute_url(key: &'static str, value: &str) -> Result<(), ConfigError> {
    match url::Url::parse(value) {
        Ok(url) if matches!(url.scheme(), "http" | "https") && url.has_host() => Ok(()),
        Ok(_) => Err(ConfigError::Invalid {
            key,
            reason: "must be an absolute http(s) URL".into(),
        }),
        Err(error) => Err(ConfigError::Invalid {
            key,
            reason: format!("is not a valid URL: {error}"),
        }),
    }
}

pub(crate) fn check_path(key: &'static str, value: &str) -> Result<(), ConfigError> {
    if value.starts_with('/') && !value.contains("//") && !value.contains(['?', '#', ' ']) {
        Ok(())
    } else {
        Err(ConfigError::Invalid {
            key,
            reason: "must be a path starting with `/`".into(),
        })
    }
}

/// The WorkOS seal takes the password as exactly 32 hex-encoded bytes, with no KDF.
fn check_cookie_password(key: &'static str, value: &str) -> Result<(), ConfigError> {
    if value.len() == 64 && value.bytes().all(|b| b.is_ascii_hexdigit()) {
        Ok(())
    } else {
        Err(ConfigError::Invalid {
            key,
            reason: "must be exactly 64 hex characters; generate one with `workos:cookie-password`"
                .into(),
        })
    }
}

fn is_cookie_name_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.')
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    use super::*;

    fn config(vars: &[(&str, &str)]) -> WorkosConfig {
        let vars: HashMap<String, String> = vars
            .iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
            .collect();
        WorkosConfig::from_lookup(|key| vars.get(key).cloned())
    }

    const HEX64: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    #[test]
    fn defaults_boot_without_any_env() {
        let config = config(&[]);
        assert_eq!(config.base_url, DEFAULT_BASE_URL);
        assert_eq!(config.routes, RoutesConfig::default());
        assert_eq!(config.home, "/");
        assert_eq!(config.cookie.name, DEFAULT_COOKIE_NAME);
        assert_eq!(config.webhooks.path, DEFAULT_WEBHOOK_PATH);
        config.validate().unwrap();
    }

    #[test]
    fn missing_credentials_are_reported_at_use_in_order() {
        assert_eq!(
            config(&[]).credentials().unwrap_err(),
            ConfigError::Missing("WORKOS_CLIENT_ID")
        );
        let c = config(&[("WORKOS_CLIENT_ID", "client_1")]);
        assert_eq!(
            c.credentials().unwrap_err(),
            ConfigError::Missing("WORKOS_API_KEY")
        );
        let c = config(&[
            ("WORKOS_CLIENT_ID", "client_1"),
            ("WORKOS_API_KEY", "sk_test"),
        ]);
        assert_eq!(
            c.credentials().unwrap_err(),
            ConfigError::Missing("WORKOS_REDIRECT_URL")
        );
        let c = config(&[
            ("WORKOS_CLIENT_ID", "client_1"),
            ("WORKOS_API_KEY", "sk_test"),
            ("WORKOS_REDIRECT_URL", "https://app.test/workos/callback"),
        ]);
        let creds = c.credentials().unwrap();
        assert_eq!(creds.client_id, "client_1");
        assert_eq!(creds.redirect_url, "https://app.test/workos/callback");
    }

    #[test]
    fn reads_every_var() {
        let c = config(&[
            ("WORKOS_BASE_URL", "http://localhost:8080/"),
            ("WORKOS_ROUTES", "false"),
            ("WORKOS_PREFIX", "auth/"),
            ("WORKOS_MARK_LOGIN_PAGE", "0"),
            ("WORKOS_HOME", "/dashboard"),
            ("WORKOS_LOGOUT_REDIRECT", "https://app.test/bye"),
            ("WORKOS_USER_CACHE_TTL", "60"),
            ("WORKOS_REFRESH_OUTAGE", "Keep"),
            ("WORKOS_LOGOUT", "Revoke"),
            ("WORKOS_WEBHOOK_SECRET", "whsec"),
            ("WORKOS_WEBHOOK_PATH", "hooks/workos"),
            ("WORKOS_SYNC_DELETE", "true"),
            ("WORKOS_COOKIE_PASSWORD", HEX64),
            (
                "WORKOS_COOKIE_PREVIOUS_PASSWORDS",
                &format!(" {HEX64} , ,{}", HEX64.to_uppercase()),
            ),
            ("WORKOS_COOKIE_NAME", "my-session"),
        ]);
        assert_eq!(c.base_url, "http://localhost:8080");
        assert!(!c.routes.enabled);
        assert_eq!(c.routes.prefix, "/auth");
        assert!(!c.routes.mark_login_page);
        assert_eq!(c.home, "/dashboard");
        assert_eq!(c.logout_redirect.as_deref(), Some("https://app.test/bye"));
        assert_eq!(c.user_cache_ttl, Duration::from_secs(60));
        assert_eq!(c.refresh_outage, RefreshOutage::Keep);
        assert_eq!(c.logout, LogoutMode::Revoke);
        assert_eq!(c.webhook_secret().unwrap(), "whsec");
        assert_eq!(c.webhooks.path, "/hooks/workos");
        assert!(c.webhooks.delete_users);
        assert_eq!(c.cookie.previous_passwords.len(), 2);
        assert_eq!(c.cookie_passwords().unwrap().count(), 3);
        assert_eq!(c.cookie.name, "my-session");
        c.validate().unwrap();
    }

    #[test]
    fn the_refresh_outage_policy_defaults_to_logout_and_rejects_typos() {
        assert_eq!(config(&[]).refresh_outage, RefreshOutage::Logout);
        let c = config(&[("WORKOS_REFRESH_OUTAGE", "logout")]);
        assert_eq!(c.refresh_outage, RefreshOutage::Logout);
        let c = config(&[("WORKOS_REFRESH_OUTAGE", "kep")]);
        assert_eq!(
            c.validate(),
            Err(ConfigError::Invalid {
                key: "WORKOS_REFRESH_OUTAGE",
                reason: "must be `logout` or `keep`".into(),
            })
        );
    }

    #[test]
    fn the_logout_mode_defaults_to_redirect_and_rejects_typos() {
        assert_eq!(config(&[]).logout, LogoutMode::Redirect);
        let c = config(&[("WORKOS_LOGOUT", "redirect")]);
        assert_eq!(c.logout, LogoutMode::Redirect);
        let c = config(&[("WORKOS_LOGOUT", "revokee")]);
        assert_eq!(
            c.validate(),
            Err(ConfigError::Invalid {
                key: "WORKOS_LOGOUT",
                reason: "must be `redirect` or `revoke`".into(),
            })
        );
    }

    #[test]
    fn unparseable_flags_keep_their_default() {
        let c = config(&[("WORKOS_ROUTES", "maybe"), ("WORKOS_SYNC_DELETE", "maybe")]);
        assert!(c.routes.enabled);
        assert!(!c.webhooks.delete_users);
    }

    #[test]
    fn cookie_password_must_be_64_hex() {
        for bad in [
            "short",
            &HEX64[..63],
            &format!("{}z", &HEX64[..63]),
            &format!("{HEX64}0"),
        ] {
            let c = config(&[("WORKOS_COOKIE_PASSWORD", bad)]);
            assert!(
                matches!(
                    c.validate(),
                    Err(ConfigError::Invalid {
                        key: "WORKOS_COOKIE_PASSWORD",
                        ..
                    })
                ),
                "{bad:?} should be rejected"
            );
        }
        let c = config(&[("WORKOS_COOKIE_PREVIOUS_PASSWORDS", "nothex")]);
        assert!(matches!(
            c.validate(),
            Err(ConfigError::Invalid {
                key: "WORKOS_COOKIE_PREVIOUS_PASSWORDS",
                ..
            })
        ));
        assert_eq!(
            config(&[]).cookie_passwords().err(),
            Some(ConfigError::Missing("WORKOS_COOKIE_PASSWORD"))
        );
    }

    #[test]
    fn urls_and_paths_are_checked() {
        let c = config(&[("WORKOS_REDIRECT_URL", "/workos/callback")]);
        assert!(matches!(
            c.validate(),
            Err(ConfigError::Invalid {
                key: "WORKOS_REDIRECT_URL",
                ..
            })
        ));
        let c = config(&[("WORKOS_BASE_URL", "ftp://api.workos.com")]);
        assert!(matches!(
            c.validate(),
            Err(ConfigError::Invalid {
                key: "WORKOS_BASE_URL",
                ..
            })
        ));
        let c = config(&[("WORKOS_HOME", "dashboard")]);
        assert!(matches!(
            c.validate(),
            Err(ConfigError::Invalid {
                key: "WORKOS_HOME",
                ..
            })
        ));
        let c = config(&[("WORKOS_HOME", "https://app.test/home")]);
        c.validate().unwrap();
        let mut c = config(&[]);
        c.routes.prefix = "workos".into();
        assert!(matches!(
            c.validate(),
            Err(ConfigError::Invalid {
                key: "WORKOS_PREFIX",
                ..
            })
        ));
        let mut c = config(&[]);
        c.cookie.name = "bad name".into();
        assert!(matches!(
            c.validate(),
            Err(ConfigError::Invalid {
                key: "WORKOS_COOKIE_NAME",
                ..
            })
        ));
    }

    #[test]
    fn path_joins_under_the_prefix() {
        assert_eq!(config(&[]).path("/login"), "/workos/login");
        assert_eq!(config(&[("WORKOS_PREFIX", "/")]).path("/login"), "/login");
    }

    #[test]
    fn debug_redacts_secrets() {
        let c = config(&[
            ("WORKOS_API_KEY", "sk_live_secret"),
            ("WORKOS_WEBHOOK_SECRET", "whsec_secret"),
            ("WORKOS_COOKIE_PASSWORD", HEX64),
            ("WORKOS_COOKIE_PREVIOUS_PASSWORDS", HEX64),
        ]);
        let debug = format!("{c:?}");
        assert!(!debug.contains("sk_live_secret"));
        assert!(!debug.contains("whsec_secret"));
        assert!(!debug.contains(HEX64));
        assert!(debug.contains("<redacted>"));
        let creds = Credentials {
            client_id: "c",
            api_key: "sk_live_secret",
            redirect_url: "u",
        };
        assert!(!format!("{creds:?}").contains("sk_live_secret"));
    }
}
