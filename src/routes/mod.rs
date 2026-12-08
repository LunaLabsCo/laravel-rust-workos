//! Our routes. Every handler is `pub`, so the app can link to them:
//! `url::route(laravel_workos::routes::login, ())`.
//!
//! | Method | Path (default prefix) | Handler |
//! | --- | --- | --- |
//! | GET | `/workos/login` | [`login`], marked as the login page unless `WORKOS_MARK_LOGIN_PAGE=false` |
//! | GET | `/workos/callback` | [`callback`] |
//! | POST | `/workos/logout` | [`logout`] |
//! | POST | `/workos/account/…` | [`account`] (v0.2) |
//!
//! In session-laravel they sit in the `web` group; in session-sealed they have no group.
//! `WORKOS_ROUTES=false` registers none of them. There is no organization-switch route in v0.1 (Q5).
//!
//! The handlers aren't generic over the store: the provider registers a type-erased login hook
//! for its `S`, which the callback and logout resolve from the container.

use laravel::routing::Routing;

use crate::config::WorkosConfig;

pub mod account;
mod callback;
mod login;
mod logout;

pub use self::callback::callback;
pub use self::login::login;
pub use self::logout::logout;

/// Registers our routes on `routing`, under `config.routes.prefix`, unless `config.routes.enabled`
/// is false.
pub fn register(routing: &mut Routing, config: &WorkosConfig) {
    todo!("U6: web group (session-laravel) or no group (sealed); login/callback/logout")
}
