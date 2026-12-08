//! Where local users come from: the [`UserStore`] trait, the one `UserProvider` impl over it
//! ([`Users<S>`]), and the stores.
//!
//! | Store (feature) | `S::User` | `Id` | Lookup per request |
//! | --- | --- | --- | --- |
//! | `MemoryStore` (`store-memory`) | [`WorkosUser`] | `String` | map read |
//! | `WorkosApiStore` (`store-workos`, default) | [`WorkosUser`] | `String` | laravel cache; WorkOS API on a miss |
//! | `DbStore` (`store-db`) | `DbUser` | `i64` | one query on `users` |
//! | `ModelStore<M>` (`store-model`) | the app's `M` | `M::Key` | the model's query |

use std::future::Future;
use std::sync::Arc;

use laravel::auth::{Authenticatable, UserProvider};
use laravel::container::Container;
use laravel::hash::PasswordHash;
use serde::{Deserialize, Serialize};

#[cfg(feature = "store-db")]
#[cfg_attr(docsrs, doc(cfg(feature = "store-db")))]
mod db;
#[cfg(feature = "store-memory")]
#[cfg_attr(docsrs, doc(cfg(feature = "store-memory")))]
mod memory;
#[cfg(feature = "store-model")]
#[cfg_attr(docsrs, doc(cfg(feature = "store-model")))]
mod model;
#[cfg(feature = "store-workos")]
#[cfg_attr(docsrs, doc(cfg(feature = "store-workos")))]
mod workos;

#[cfg(feature = "store-db")]
pub use self::db::{DbStore, DbUser};
#[cfg(feature = "store-memory")]
pub use self::memory::MemoryStore;
#[cfg(feature = "store-model")]
pub use self::model::{ModelStore, WorkosModel};
#[cfg(feature = "store-workos")]
pub use self::workos::WorkosApiStore;

/// A WorkOS user's profile, as the callback and webhooks see it (from `workos::User`).
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[non_exhaustive]
pub struct Profile {
    /// The WorkOS user ID (`user_…`).
    pub workos_id: String,
    /// The email.
    pub email: String,
    /// Whether WorkOS verified the email.
    pub email_verified: bool,
    /// The first name.
    pub first_name: Option<String>,
    /// The last name.
    pub last_name: Option<String>,
    /// The profile picture URL.
    pub avatar_url: Option<String>,
    /// WorkOS's `updated_at` (RFC 3339), for the webhook ordering guard.
    pub updated_at: String,
}

impl Profile {
    /// `first last`, like PHP's `createUsing`, skipping a blank part (`None` when both are blank).
    ///
    /// PHP joins the raw values, which gives `" "` for a user with no name; this doesn't.
    pub fn name(&self) -> Option<String> {
        let parts: Vec<&str> = [self.first_name.as_deref(), self.last_name.as_deref()]
            .into_iter()
            .flatten()
            .map(str::trim)
            .filter(|part| !part.is_empty())
            .collect();
        (!parts.is_empty()).then(|| parts.join(" "))
    }
}

impl From<::workos::User> for Profile {
    fn from(user: ::workos::User) -> Self {
        Self {
            workos_id: user.id,
            email: user.email,
            email_verified: user.email_verified,
            first_name: user.first_name,
            last_name: user.last_name,
            avatar_url: user.profile_picture_url,
            updated_at: user.updated_at,
        }
    }
}

/// A store's refusal to let a WorkOS user in, such as an invite-only app's
/// [`WorkosModel::create_from_profile`](crate::store::WorkosModel) for an email with no invite.
/// Return it from [`UserStore::sync`] (or a model's `create_from_profile`) as
/// `Err(Refused::new("…").into())`.
///
/// The crate then revokes the WorkOS session the sign-in just created, so none is left behind,
/// and answers:
/// - on the AuthKit callback, `403`;
/// - on the custom sign-in routes (`signin` feature), a field error on `email` with the message
///   ([`SignInError::Refused`](crate::signin::SignInError)).
///
/// ```ignore
/// async fn create_from_profile(profile: &Profile) -> laravel::Result<Self> {
///     if !Invite::open_for(&profile.email).await? {
///         return Err(Refused::new("Você precisa de um convite para entrar.").into());
///     }
///     create!(User { /* … */ }).await
/// }
/// ```
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error, laravel::errors::Status)]
#[error("{message}")]
#[status(403)]
pub struct Refused {
    message: String,
}

impl Refused {
    /// A refusal with `message`, which the visitor sees on the sign-in routes.
    pub fn new(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
        }
    }

    /// The message.
    pub fn message(&self) -> &str {
        &self.message
    }
}

/// What [`UserStore::sync`] did.
#[derive(Clone, Debug)]
#[non_exhaustive]
pub enum Synced<U> {
    /// A new local user was created (the callback dispatches [`UserRegistered`](crate::events::UserRegistered)).
    Created(U),
    /// An existing local user was found (and updated).
    Existing(U),
}

impl<U> Synced<U> {
    /// The local user.
    pub fn user(&self) -> &U {
        match self {
            Self::Created(user) | Self::Existing(user) => user,
        }
    }

    /// The local user, by value.
    pub fn into_user(self) -> U {
        match self {
            Self::Created(user) | Self::Existing(user) => user,
        }
    }

    /// Whether the user was created.
    pub fn was_created(&self) -> bool {
        matches!(self, Self::Created(_))
    }
}

/// One verified change from a webhook or the Events API, for [`UserStore::apply`].
///
/// **Not implemented in 0.1** (`webhooks` is a v0.2 feature): nothing produces these yet.
#[cfg(feature = "webhooks")]
#[cfg_attr(docsrs, doc(cfg(feature = "webhooks")))]
#[derive(Clone, Debug)]
#[non_exhaustive]
pub enum StoreChange {
    /// `user.updated` (and `user.created` for a user the store already has): update if newer
    /// than the stored `updated_at`.
    Updated(Profile),
    /// `user.deleted`: delete the local user (only when `WORKOS_SYNC_DELETE=true`).
    Deleted {
        /// The WorkOS user ID.
        workos_id: String,
    },
}

/// A source of local users for WorkOS identities.
///
/// Implement it for a custom store; [`Users<S>`] turns it into the framework's `UserProvider`.
pub trait UserStore: Send + Sync + Sized + 'static {
    /// The local user type the session guard holds.
    type User: Authenticatable + Clone;

    /// Builds the store (a container singleton factory).
    fn build(container: &Container) -> impl Future<Output = laravel::Result<Self>> + Send;

    /// Finds a user by local ID. Runs on every request that asks for the user, so it must not call
    /// the WorkOS API every time.
    fn find(
        &self,
        id: &<Self::User as Authenticatable>::Id,
    ) -> impl Future<Output = laravel::Result<Option<Self::User>>> + Send;

    /// Finds a user by WorkOS user ID.
    fn find_by_workos_id(
        &self,
        workos_id: &str,
    ) -> impl Future<Output = laravel::Result<Option<Self::User>>> + Send;

    /// Callback path: find by WorkOS ID, else create, else update. Returns the local user.
    fn sync(
        &self,
        profile: &Profile,
    ) -> impl Future<Output = laravel::Result<Synced<Self::User>>> + Send;

    /// Migrations the store needs, which our provider registers for the app's store only (so an
    /// app that compiles `store-db` but uses another store isn't migrated). `DbStore` returns its
    /// `users` migration.
    #[cfg(any(feature = "store-db", feature = "store-model"))]
    #[cfg_attr(docsrs, doc(cfg(any(feature = "store-db", feature = "store-model"))))]
    fn migrations() -> Option<laravel::db::Migrations> {
        None
    }

    /// Webhook path (v0.2): apply one verified change. Must ignore an update older than the
    /// stored one (Q10). Stores that keep nothing locally can keep the default no-op.
    ///
    /// **Not implemented in 0.1:** nothing calls it yet, and `DbStore`/`ModelStore` panic.
    #[cfg(feature = "webhooks")]
    #[cfg_attr(docsrs, doc(cfg(feature = "webhooks")))]
    fn apply(&self, change: &StoreChange) -> impl Future<Output = laravel::Result<()>> + Send {
        let _ = change;
        async { Ok(()) }
    }
}

/// The framework `UserProvider` over a [`UserStore`]: the session guard's provider
/// (`auth.session::<Users<S>>()`), with the password and remember-token methods as no-ops.
pub struct Users<S>(Arc<S>);

impl<S> Users<S> {
    /// Wraps a store.
    pub fn new(store: Arc<S>) -> Self {
        Self(store)
    }

    /// The store.
    pub fn store(&self) -> &Arc<S> {
        &self.0
    }
}

impl<S> Clone for Users<S> {
    fn clone(&self) -> Self {
        Self(Arc::clone(&self.0))
    }
}

impl<S: UserStore> UserProvider for Users<S> {
    type User = S::User;

    async fn find(
        &self,
        id: &<S::User as Authenticatable>::Id,
    ) -> laravel::Result<Option<S::User>> {
        self.0.find(id).await
    }

    /// WorkOS users don't log in with a password.
    async fn find_for_login(&self, _login: &str) -> laravel::Result<Option<S::User>> {
        Ok(None)
    }

    async fn update_password(
        &self,
        _user: &S::User,
        _password: &PasswordHash,
    ) -> laravel::Result<()> {
        Ok(())
    }

    /// `Auth::logout` always calls this; WorkOS owns sessions, so it's a no-op.
    async fn update_remember_token(&self, _user: &S::User, _token: &str) -> laravel::Result<()> {
        Ok(())
    }
}

/// The crate's own user type for `MemoryStore`, `WorkosApiStore` and session-sealed.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[non_exhaustive]
pub struct WorkosUser {
    /// The WorkOS user ID (`user_…`); also the local ID.
    pub id: String,
    /// The email.
    pub email: String,
    /// `first last`.
    pub name: Option<String>,
    /// The profile picture URL.
    pub avatar_url: Option<String>,
    /// Whether WorkOS verified the email.
    pub email_verified: bool,
}

impl From<&Profile> for WorkosUser {
    fn from(profile: &Profile) -> Self {
        Self {
            id: profile.workos_id.clone(),
            email: profile.email.clone(),
            name: profile.name(),
            avatar_url: profile.avatar_url.clone(),
            email_verified: profile.email_verified,
        }
    }
}

impl Authenticatable for WorkosUser {
    type Id = String;

    fn auth_id(&self) -> String {
        self.id.clone()
    }

    fn auth_password(&self) -> Option<&PasswordHash> {
        None
    }

    fn remember_token(&self) -> Option<&str> {
        None
    }
}
