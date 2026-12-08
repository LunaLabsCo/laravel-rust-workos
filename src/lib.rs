//! WorkOS AuthKit for [Laravel Rust](https://github.com/laravel/rust-framework): login, sessions,
//! organization roles and permissions, and user sync.
//!
//! **Unaffiliated community package.** Not made or endorsed by Laravel or WorkOS. It follows the
//! PHP [`laravel/workos`](https://github.com/laravel/workos) package wherever Rust and Laravel Rust
//! allow.
//!
//! ```no_run
//! use laravel_workos::WithWorkos;
//! # #[cfg(feature = "store-workos")]
//! # fn app() -> laravel::Application {
//! laravel::Application::configure()
//!     .with_workos::<laravel_workos::store::WorkosApiStore>()
//!     .create()
//! # }
//! ```
//!
//! That is for a new app. An app that already has a session guard (such as one from the official
//! starter kit) keeps it, and adds only our provider over its own model with
//! [`ModelStore`](store::ModelStore) (`store-model`):
//!
//! ```ignore
//! laravel::Application::configure()
//!     .with_auth(|auth, _| { auth.session::<laravel::model::Users<User>>(); }) // the app's own
//!     .with_providers(|providers| {
//!         providers.add(laravel_workos::WorkosServiceProvider::<laravel_workos::store::ModelStore<User>>::new());
//!     })
//! # ;
//! ```
//!
//! Policies take a [`Member<U>`]: the app's user plus the verified WorkOS claims.
//!
//! # Features
//!
//! | Feature | Enables | Default |
//! | --- | --- | --- |
//! | `session-laravel` | tokens in the Laravel session, `with_workos::<Store>()` | yes |
//! | `store-workos` | `WorkosApiStore`: users from the WorkOS API, cached | yes |
//! | `store-memory` | `MemoryStore` | no |
//! | `store-db` | `DbStore` + migration; needs a driver feature | no |
//! | `store-model` | `ModelStore<M>` over the app's own model; needs a driver feature | no |
//! | `sqlite` / `postgres` / `mysql` | the matching `laravel-rust/database-*` driver | no |
//! | `testing` | token minting, a fake WorkOS, acting helpers | no |
//! | `signin` | your own sign-in screens over WorkOS User Management; implies `session-laravel` (**0.2 work in progress**: the core, the verify-email step and magic codes) | no |
//! | `session-sealed` | tokens in a sealed cookie, `with_workos_sealed()` (**v0.3, not implemented**) | no |
//! | `webhooks` | the webhook route, store sync, typed events, the poller (**v0.2, not implemented**) | no |
//!
//! The last two compile, so their API can be reviewed on docs.rs, but their functions panic
//! with `todo!()`. Don't enable them in an app yet.

#![cfg_attr(docsrs, feature(doc_cfg))]
#![warn(missing_docs)]

#[cfg(not(any(feature = "session-laravel", feature = "session-sealed")))]
compile_error!("laravel-rust-workos: enable `session-laravel` (default) or `session-sealed`.");

#[cfg(all(
    feature = "session-laravel",
    not(any(
        feature = "store-memory",
        feature = "store-workos",
        feature = "store-db",
        feature = "store-model"
    ))
))]
compile_error!(
    "laravel-rust-workos: `session-laravel` needs a user store: enable `store-workos` (default), \
     `store-db`, `store-model` or `store-memory`."
);

pub mod abilities;
pub mod auth;
mod builder;
pub mod claims;
pub mod client;
pub mod config;
pub mod console;
pub mod error;
pub mod events;
pub mod member;
pub mod provider;
pub mod refresh;
pub mod routes;
pub mod session;
#[cfg(feature = "signin")]
#[cfg_attr(docsrs, doc(cfg(feature = "signin")))]
pub mod signin;
pub mod store;
#[cfg(feature = "testing")]
#[cfg_attr(docsrs, doc(cfg(feature = "testing")))]
pub mod testing;
pub mod verify;
#[cfg(feature = "webhooks")]
#[cfg_attr(docsrs, doc(cfg(feature = "webhooks")))]
pub mod webhooks;

/// The WorkOS SDK this crate is built on (`workos =3.7.0`), for the types we expose.
pub use workos;

#[cfg(feature = "session-laravel")]
pub use crate::auth::auth;
pub use crate::builder::WithWorkos;
pub use crate::claims::Claims;
pub use crate::client::Workos;
pub use crate::config::WorkosConfig;
pub use crate::error::{ApiErrorKind, Error, Reason, Result};
pub use crate::member::Member;
#[cfg(feature = "session-sealed")]
pub use crate::provider::SealedServiceProvider;
#[cfg(feature = "session-laravel")]
pub use crate::provider::WorkosServiceProvider;
#[cfg(feature = "session-sealed")]
#[cfg_attr(docsrs, doc(cfg(feature = "session-sealed")))]
pub use crate::session::sealed;
pub use crate::store::{Profile, Refused, UserStore, Users, WorkosUser};

/// `use laravel_workos::prelude::*;` for handlers and policies.
pub mod prelude {
    pub use crate::WithWorkos;
    pub use crate::abilities::{has_permission, has_role, in_organization};
    pub use crate::member::Member;
    #[cfg(feature = "session-sealed")]
    pub use crate::session::sealed::WorkosGuard;
}
