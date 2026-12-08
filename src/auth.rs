//! The auth half of the setup, which a package can't do from its provider (gap L1:
//! `Registrar` has no auth accessor). `WithWorkos::with_workos`
//! calls it; apps that prefer the explicit form write
//! `.with_auth(|auth, config| laravel_workos::auth::<DbStore>(auth, config))`.
//!
//! An app that already has a session guard (such as one from the official starter kit) doesn't
//! call either: it keeps its guard and adds only our provider, with
//! [`ModelStore`](crate::store::ModelStore) (`store-model`).

#[cfg(feature = "session-laravel")]
use std::panic::Location;

use laravel::auth::{__PageKind, AuthConfig};
use laravel::config::Config;

use crate::config::WorkosConfig;
use crate::routes;
#[cfg(feature = "session-laravel")]
use crate::store::{UserStore, Users};

/// Registers the session guard over [`Users<S>`] and, when our routes are on and
/// `WORKOS_MARK_LOGIN_PAGE` isn't `false`, marks our login route as the login page.
///
/// # Panics
///
/// When the app already registered a session guard (the framework allows one). Keep the app's
/// guard and register only our provider instead, with `ModelStore<User>` (`store-model`).
#[cfg(feature = "session-laravel")]
#[cfg_attr(docsrs, doc(cfg(feature = "session-laravel")))]
#[track_caller]
pub fn auth<S: UserStore>(auth: &mut AuthConfig, config: &Config) {
    register::<S>(auth, config, Location::caller());
}

/// [`auth`], reporting a second session guard at `at` (the app's `with_workos` or `auth` call).
#[cfg(feature = "session-laravel")]
pub(crate) fn register<S: UserStore>(
    auth: &mut AuthConfig,
    config: &Config,
    at: &'static Location<'static>,
) {
    if let Some(existing) = existing_guard(auth) {
        panic!(
            "{}",
            second_guard_message(existing, std::any::type_name::<S>(), at)
        );
    }
    auth.session::<Users<S>>();
    mark_login_page(auth, config);
}

/// The user type of the session guard `auth` already has, if any.
///
/// `AuthConfig` has no accessor for it, so this reads its `Debug` output
/// (`AuthConfig { session: Some("app::models::User"), .. }`). That is safe only because
/// `laravel-rust` is pinned exactly; a test pins the format (UPSTREAM FW-12).
#[cfg(feature = "session-laravel")]
pub(crate) fn existing_guard(auth: &AuthConfig) -> Option<String> {
    let debug = format!("{auth:?}");
    let rest = debug.split_once("session: Some(\"")?.1;
    Some(rest.split_once('"')?.0.to_owned())
}

/// Whether `auth` already has a login page (such as the app's `#[auth::page(login)]`).
///
/// Read from `AuthConfig`'s `Debug` output, like [`existing_guard`] (FW-12).
fn has_login_page(auth: &AuthConfig) -> bool {
    format!("{auth:?}").contains("login: Some(")
}

/// The panic for a second session guard: what to write instead.
#[cfg(feature = "session-laravel")]
fn second_guard_message(existing: String, store: &str, at: &Location<'_>) -> String {
    let user = existing.rsplit("::").next().unwrap_or(&existing).to_owned();
    format!(
        "laravel-rust-workos ({at}): the app already has a session guard, for `{existing}`, and an \
         app has one. `with_workos::<{store}>()` / `laravel_workos::auth` would add a second one.\n\
         To sign WorkOS users in as your own `{user}` through your guard, keep \
         `auth.session::<model::Users<{user}>>()`, implement `laravel_workos::store::WorkosModel` \
         for `{user}` (feature `store-model`), and add only our provider:\n\n    \
         .with_providers(|providers| {{\n        \
         providers.add(laravel_workos::WorkosServiceProvider::<laravel_workos::store::ModelStore<{user}>>::new());\n    \
         }})\n\n\
         Or remove your own session guard to let laravel-rust-workos register its one."
    )
}

/// Marks our login route as the login page, if our routes are registered,
/// `WORKOS_MARK_LOGIN_PAGE` isn't `false`, and the app hasn't marked its own login page yet (gap
/// L7: `__page` is hidden API; FW-3).
///
/// An app's `#[laravel::auth::page(login)]` is registered before any `with_auth` callback, so it
/// always wins: we leave it, and the app's starter login page keeps working. A page the app marks
/// in a `with_auth` *after* `with_workos` clashes with ours at boot; set
/// `WORKOS_MARK_LOGIN_PAGE=false` for that.
///
/// [`auth`] and `with_workos` call it. An app that keeps its own session guard and adds only our
/// provider can call it in `with_auth` to make our login route its login page:
/// `.with_auth(laravel_workos::auth::mark_login_page)`.
pub fn mark_login_page(auth: &mut AuthConfig, config: &Config) {
    let enabled = config
        .get::<WorkosConfig>()
        .is_none_or(|c| c.routes.enabled && c.routes.mark_login_page);
    if enabled && has_login_page(auth) {
        tracing::debug!(
            "laravel-rust-workos: the app marks its own login page, so ours isn't marked"
        );
        return;
    }
    if enabled {
        auth.__page(
            __PageKind::Login,
            routes::login,
            concat!(file!(), ":", line!()),
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(feature = "session-laravel")]
    #[test]
    fn existing_guard_reads_the_guard_type_from_debug() {
        let mut auth = AuthConfig::default();
        assert_eq!(existing_guard(&auth), None);
        #[cfg(feature = "store-memory")]
        {
            auth.session::<Users<crate::store::MemoryStore>>();
            assert_eq!(
                existing_guard(&auth).as_deref(),
                Some(std::any::type_name::<crate::store::WorkosUser>())
            );
        }
        let _ = &mut auth;
    }

    async fn own_login() -> &'static str {
        "own"
    }

    #[test]
    fn has_login_page_reads_the_login_mark_from_debug() {
        let mut auth = AuthConfig::default();
        assert!(!has_login_page(&auth));
        auth.__page(__PageKind::Home, own_login, "here");
        assert!(!has_login_page(&auth), "another kind of page");
        auth.__page(__PageKind::Login, own_login, "here");
        assert!(has_login_page(&auth));
    }

    #[cfg(feature = "session-laravel")]
    #[test]
    fn the_second_guard_message_says_what_to_write() {
        let message = second_guard_message(
            "app::models::user::User".to_owned(),
            "laravel_workos::store::WorkosApiStore",
            Location::caller(),
        );
        assert!(message.contains("ModelStore<User>"), "{message}");
        assert!(message.contains("auth.session::<model::Users<User>>()"));
        assert!(message.contains("src/auth.rs"), "the location: {message}");
    }
}
