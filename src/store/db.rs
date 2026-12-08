use laravel::auth::Authenticatable;
use laravel::container::Container;
use laravel::hash::PasswordHash;
use laravel::time::Timestamp;

use super::{Profile, StoreChange, Synced, UserStore};

/// A row of the `users` table, with the PHP package's columns (`workos_id`, `avatar`).
#[derive(Clone, Debug, PartialEq)]
#[non_exhaustive]
pub struct DbUser {
    /// The local ID.
    pub id: i64,
    /// The WorkOS user ID (unique).
    pub workos_id: String,
    /// `first last`.
    pub name: String,
    /// The email.
    pub email: String,
    /// The profile picture URL (PHP stores `''` when unset).
    pub avatar: String,
    /// When the email was verified (set at creation, like PHP).
    pub email_verified_at: Option<Timestamp>,
}

impl Authenticatable for DbUser {
    type Id = i64;

    fn auth_id(&self) -> i64 {
        self.id
    }

    fn auth_password(&self) -> Option<&PasswordHash> {
        None
    }

    fn remember_token(&self) -> Option<&str> {
        None
    }
}

/// Users in the app's database, in a `users` table with a unique `workos_id` column. Ships a
/// migration. Needs a database driver feature (`sqlite`, `postgres`, `mysql`).
#[derive(Clone, Debug, Default)]
pub struct DbStore;

impl UserStore for DbStore {
    type User = DbUser;

    async fn build(container: &Container) -> laravel::Result<Self> {
        Ok(Self)
    }

    async fn find(&self, id: &i64) -> laravel::Result<Option<DbUser>> {
        todo!("U5: db::query!")
    }

    async fn find_by_workos_id(&self, workos_id: &str) -> laravel::Result<Option<DbUser>> {
        todo!("U5")
    }

    async fn sync(&self, profile: &Profile) -> laravel::Result<Synced<DbUser>> {
        todo!("U5: upsert on workos_id; PHP updates only the avatar of an existing user")
    }

    async fn apply(&self, change: &StoreChange) -> laravel::Result<()> {
        todo!("W2")
    }
}
