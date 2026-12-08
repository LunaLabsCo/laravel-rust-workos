use std::future::Future;
use std::marker::PhantomData;

use laravel::auth::Authenticatable;
use laravel::container::Container;
use laravel::db::{self, col};
use laravel::model::Model;

#[cfg(feature = "webhooks")]
use super::StoreChange;
use super::{Profile, Synced, UserStore};
use crate::error::Error;

/// The app's own user model, for [`ModelStore<M>`]: how a WorkOS user becomes a row of it.
///
/// The crate finds users by the `workos_id` column ([`WORKOS_ID_COLUMN`](Self::WORKOS_ID_COLUMN))
/// and by key. Creating, updating and linking users are the app's, written with its own `create!`
/// and `update!`, like PHP's `createUsing` / `updateUsing` callbacks:
///
/// ```ignore
/// use laravel::model::{create, update};
/// use laravel_workos::store::{Profile, WorkosModel};
///
/// impl WorkosModel for User {
///     fn workos_id(&self) -> Option<&str> {
///         self.workos_id.as_deref()
///     }
///
///     // PHP's `createUsing`.
///     async fn create_from_profile(profile: &Profile) -> laravel::Result<Self> {
///         create!(User {
///             name: profile.name().unwrap_or_default(),
///             email: profile.email.clone(),
///             email_verified_at: laravel::now(),
///             workos_id: profile.workos_id.clone(),
///             avatar: profile.avatar_url.clone().unwrap_or_default(),
///             // `password` is required by the `Authenticatable` derive: an unguessable one
///             // means the user can only sign in with WorkOS (or after a password reset).
///             password: laravel::str::random(64),
///         })
///         .await
///     }
///
///     // Optional (the default does nothing): PHP's `updateUsing`, where only the avatar
///     // follows WorkOS.
///     async fn update_from_profile(&mut self, profile: &Profile) -> laravel::Result<()> {
///         update!(self { avatar: profile.avatar_url.clone().unwrap_or_default() }).await
///     }
///
///     // Optional: link a password user to their WorkOS identity by verified email.
///     async fn find_existing(profile: &Profile) -> laravel::Result<Option<Self>> {
///         if !profile.email_verified {
///             return Ok(None);
///         }
///         User::first_where(User::email.eq(&profile.email)).await
///     }
///
///     async fn link(&mut self, profile: &Profile) -> laravel::Result<()> {
///         update!(self {
///             workos_id: profile.workos_id.clone(),
///             avatar: profile.avatar_url.clone().unwrap_or_default(),
///         })
///         .await
///     }
/// }
/// ```
///
/// The `Authenticatable` derive requires `password` and `remember_token` fields (gap L15), so the
/// table needs those columns. An app with password login already has them.
pub trait WorkosModel: Model + Authenticatable<Id = <Self as Model>::Key> {
    /// The column that holds the WorkOS user ID (nullable and unique). `workos_id`, like PHP.
    const WORKOS_ID_COLUMN: &'static str = "workos_id";

    /// The user's WorkOS user ID: `None` for a user who never signed in with WorkOS.
    fn workos_id(&self) -> Option<&str>;

    /// Creates the row for a WorkOS user seen for the first time (PHP's `createUsing`). The
    /// callback then dispatches [`UserRegistered`](crate::events::UserRegistered).
    ///
    /// It must store `profile.workos_id` in [`WORKOS_ID_COLUMN`](Self::WORKOS_ID_COLUMN).
    ///
    /// An invite-only app refuses a user it has no invite for with
    /// `Err(Refused::new("…").into())` ([`Refused`](crate::Refused)): the sign-in ends with the
    /// message (a `403` on the callback), and the WorkOS session it created is revoked.
    fn create_from_profile(profile: &Profile)
    -> impl Future<Output = laravel::Result<Self>> + Send;

    /// Updates the row on a later sign-in (PHP's `updateUsing`).
    ///
    /// The default does nothing, for a model without an `avatar` column. PHP's default updates
    /// only `avatar`; override this to do the same.
    fn update_from_profile(
        &mut self,
        profile: &Profile,
    ) -> impl Future<Output = laravel::Result<()>> + Send {
        let _ = profile;
        async { Ok(()) }
    }

    /// Finds an existing user to link to a WorkOS user that no row has yet, such as a password
    /// user with the same email. `None` (the default, like PHP) creates a new user instead.
    ///
    /// **Match only on something WorkOS verified:** check `profile.email_verified` before matching
    /// by email, or anyone who can add an unverified email to a WorkOS account takes over the
    /// local user.
    ///
    /// When this returns `None` and creating the user breaks another unique index (a password
    /// user already has the email), the sign-in is refused with
    /// [`Error::UserConflict`](crate::error::Error::UserConflict), a `403`.
    fn find_existing(
        profile: &Profile,
    ) -> impl Future<Output = laravel::Result<Option<Self>>> + Send {
        let _ = profile;
        async { Ok(None) }
    }

    /// Links a user that [`find_existing`](Self::find_existing) returned: stores
    /// `profile.workos_id` in [`WORKOS_ID_COLUMN`](Self::WORKOS_ID_COLUMN), so later sign-ins find
    /// the user by WorkOS ID (and update it with
    /// [`update_from_profile`](Self::update_from_profile)).
    ///
    /// The default fails: implement it when you implement `find_existing`.
    fn link(&mut self, profile: &Profile) -> impl Future<Output = laravel::Result<()>> + Send {
        let _ = profile;
        async {
            Err(laravel::Error::msg(format!(
                "`WorkosModel::find_existing` returned a `{}` to link, but `WorkosModel::link` isn't \
                 implemented: implement it to store the WorkOS ID",
                std::any::type_name::<Self>()
            )))
        }
    }
}

/// Users in the app's own model `M` (`store-model`).
///
/// Use it in an app that already has a session guard for its model, such as an app from the
/// official starter kit, which registers `auth.session::<model::Users<User>>()`: keep that guard
/// and add only our provider, [`WorkosServiceProvider::<ModelStore<User>>`](crate::WorkosServiceProvider).
/// The callback signs the app's `User` in through the app's guard, and password login keeps
/// working. A new app can use `with_workos::<ModelStore<User>>()` instead.
///
/// On the callback, like PHP: the user with the WorkOS ID is updated
/// ([`WorkosModel::update_from_profile`]); else a user that
/// [`WorkosModel::find_existing`] returns is linked ([`WorkosModel::link`]); else one is created
/// ([`WorkosModel::create_from_profile`]). When creating breaks another unique index, such as a
/// password user's `email` that `find_existing` didn't link, the sign-in is refused with
/// [`Error::UserConflict`](crate::error::Error::UserConflict) (`403`).
pub struct ModelStore<M>(PhantomData<fn() -> M>);

impl<M> ModelStore<M> {
    /// The store.
    pub fn new() -> Self {
        Self(PhantomData)
    }
}

impl<M> Default for ModelStore<M> {
    fn default() -> Self {
        Self::new()
    }
}

impl<M> std::fmt::Debug for ModelStore<M> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "ModelStore<{}>", std::any::type_name::<M>())
    }
}

impl<M: WorkosModel> ModelStore<M> {
    /// The query for the user with this WorkOS ID.
    fn by_workos_id(workos_id: &str) -> db::Builder<M> {
        laravel::model::__query::<M>().filter(
            col(format!("{}.{}", M::META.table, M::WORKOS_ID_COLUMN)).eq(workos_id.to_owned()),
        )
    }

    /// Links `user` (from `find_existing`) to `profile`, refusing a user that is already linked to
    /// another WorkOS user.
    async fn link(mut user: M, profile: &Profile) -> laravel::Result<M> {
        if let Some(linked) = user.workos_id().filter(|id| *id != profile.workos_id) {
            return Err(laravel::Error::msg(format!(
                "`WorkosModel::find_existing` returned the `{}` with ID {:?}, which is already \
                 linked to WorkOS user {linked}, for WorkOS user {}",
                std::any::type_name::<M>(),
                serde_json::to_string(&user.auth_id()).unwrap_or_default(),
                profile.workos_id,
            )));
        }
        user.link(profile).await?;
        Ok(user)
    }

    /// `user` after [`WorkosModel::update_from_profile`].
    async fn update(mut user: M, profile: &Profile) -> laravel::Result<M> {
        user.update_from_profile(profile).await?;
        Ok(user)
    }
}

impl<M: WorkosModel> UserStore for ModelStore<M> {
    type User = M;

    async fn build(_container: &Container) -> laravel::Result<Self> {
        Ok(Self::new())
    }

    async fn find(&self, id: &M::Id) -> laravel::Result<Option<M>> {
        laravel::model::__query::<M>().find(id.clone()).await
    }

    async fn find_by_workos_id(&self, workos_id: &str) -> laravel::Result<Option<M>> {
        Self::by_workos_id(workos_id).first().await
    }

    async fn sync(&self, profile: &Profile) -> laravel::Result<Synced<M>> {
        if let Some(user) = self.find_by_workos_id(&profile.workos_id).await? {
            return Ok(Synced::Existing(Self::update(user, profile).await?));
        }
        if let Some(user) = M::find_existing(profile).await? {
            return Ok(Synced::Existing(Self::link(user, profile).await?));
        }
        match M::create_from_profile(profile).await {
            Ok(user) => Ok(Synced::Created(user)),
            // A concurrent first sign-in created the same `workos_id` first: use its row.
            Err(error) if db::is_unique_violation(&error) => {
                // Read the writer: a replica may not have the winning row yet.
                let winner = Self::by_workos_id(&profile.workos_id)
                    .use_write_connection()
                    .first()
                    .await?;
                match winner {
                    Some(user) => Ok(Synced::Existing(Self::update(user, profile).await?)),
                    // Another unique column (such as `email`) clashed: a local user has this
                    // email but `find_existing` didn't link it (unverified, or no linking).
                    // Never match by email here; refuse the sign-in.
                    None => Err(Error::UserConflict {
                        workos_id: profile.workos_id.clone(),
                    }
                    .into_laravel()),
                }
            }
            Err(error) => Err(error),
        }
    }

    #[cfg(feature = "webhooks")]
    async fn apply(&self, _change: &StoreChange) -> laravel::Result<()> {
        todo!("W2: webhook sync is not implemented yet")
    }
}
