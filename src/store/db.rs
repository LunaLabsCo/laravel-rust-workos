use laravel::auth::Authenticatable;
use laravel::container::Container;
use laravel::db::{self, AnyRow, FromRow, Migrations, col, values};
use laravel::hash::PasswordHash;
use laravel::time::Timestamp;

use super::{Profile, StoreChange, Synced, UserStore};

/// The table `DbStore` reads and writes. A configurable name would need `AssertSqlSafe`.
const TABLE: &str = "users";

/// The columns `DbUser` reads. Named explicitly: the app's table may have more (`password`, …).
const COLUMNS: [&str; 6] = [
    "id",
    "workos_id",
    "name",
    "email",
    "avatar",
    "email_verified_at",
];

db::migrations!(fn embedded_migrations = "database/migrations");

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

impl FromRow for DbUser {
    fn from_row(row: &AnyRow) -> laravel::Result<Self> {
        Ok(Self {
            id: row.try_get("id")?,
            // NULL only in rows that predate the migration on an app's existing `users` table
            // (users who never signed in with WorkOS).
            workos_id: row
                .try_get::<Option<String>>("workos_id")?
                .unwrap_or_default(),
            name: row.try_get("name")?,
            email: row.try_get("email")?,
            avatar: row.try_get::<Option<String>>("avatar")?.unwrap_or_default(),
            email_verified_at: row.try_get("email_verified_at")?,
        })
    }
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
/// migration ([`DbStore::migrations`]). Needs a database driver feature (`sqlite`, `postgres`,
/// `mysql`).
///
/// Like the PHP package, [`sync`](UserStore::sync) creates a user with `name`, `email`,
/// `workos_id`, `avatar` and `email_verified_at = now`, and on later sign-ins updates only the
/// `avatar`. If the app's `users` table has other `NOT NULL` columns without defaults (such as
/// `password`), make them nullable, or inserts fail.
#[derive(Clone, Debug, Default)]
pub struct DbStore;

impl DbStore {
    /// The migration that creates the `users` table, or adds `workos_id`, `avatar` and
    /// `email_verified_at` to an existing one. Register it with `with_migrations` (or
    /// `Registrar::migrations` from a provider).
    pub fn migrations() -> Migrations {
        embedded_migrations()
    }

    async fn insert(profile: &Profile) -> laravel::Result<DbUser> {
        let now = now();
        let name = full_name(profile);
        let avatar = profile.avatar_url.clone().unwrap_or_default();
        let id = db::table(TABLE)
            .insert_get_id(
                values! {
                    name: name.as_str(),
                    email: profile.email.as_str(),
                    email_verified_at: now,
                    workos_id: profile.workos_id.as_str(),
                    avatar: avatar.as_str(),
                    created_at: now,
                    updated_at: now,
                },
                "id",
            )
            .await?;
        Ok(DbUser {
            id,
            workos_id: profile.workos_id.clone(),
            name,
            email: profile.email.clone(),
            avatar,
            email_verified_at: Some(now),
        })
    }

    /// PHP's `updateUsing`: only the avatar follows WorkOS (the name and email stay local).
    async fn update(mut user: DbUser, profile: &Profile) -> laravel::Result<DbUser> {
        let avatar = profile.avatar_url.clone().unwrap_or_default();
        let id = user.id;
        db::table(TABLE)
            .filter(col("id").eq(id))
            .update(values! {
                avatar: avatar.as_str(),
                updated_at: now(),
            })
            .await?;
        user.avatar = avatar;
        Ok(user)
    }
}

impl UserStore for DbStore {
    type User = DbUser;

    async fn build(container: &Container) -> laravel::Result<Self> {
        Ok(Self)
    }

    async fn find(&self, id: &i64) -> laravel::Result<Option<DbUser>> {
        db::query!("SELECT id, workos_id, name, email, avatar, email_verified_at FROM users WHERE id = {id}")
            .select_one_as()
            .await
    }

    async fn find_by_workos_id(&self, workos_id: &str) -> laravel::Result<Option<DbUser>> {
        by_workos_id(workos_id).first().await
    }

    async fn sync(&self, profile: &Profile) -> laravel::Result<Synced<DbUser>> {
        if let Some(user) = self.find_by_workos_id(&profile.workos_id).await? {
            return Ok(Synced::Existing(Self::update(user, profile).await?));
        }
        match Self::insert(profile).await {
            Ok(user) => Ok(Synced::Created(user)),
            // A concurrent first sign-in inserted the same `workos_id` first: use its row.
            Err(error) if db::is_unique_violation(&error) => {
                // Read the writer: a replica may not have the winning row yet.
                let winner = by_workos_id(&profile.workos_id)
                    .use_write_connection()
                    .first()
                    .await?;
                match winner {
                    Some(user) => Ok(Synced::Existing(Self::update(user, profile).await?)),
                    // Another unique column (such as `email`) clashed: never match by email.
                    None => Err(error),
                }
            }
            Err(error) => Err(error),
        }
    }

    async fn apply(&self, change: &StoreChange) -> laravel::Result<()> {
        todo!("W2")
    }
}

/// `DbUser`'s columns for the user with this WorkOS ID.
fn by_workos_id(workos_id: &str) -> db::Builder {
    db::table(TABLE)
        .select(COLUMNS)
        .filter(col("workos_id").eq(workos_id))
}

/// The current time in whole seconds, as `timestamp` columns store it on every driver (so the
/// returned user equals the stored row). Uses the app clock, which tests can stop.
fn now() -> Timestamp {
    let now = laravel::now().timestamp();
    Timestamp::from_second(now.as_second()).unwrap_or(now)
}

/// `first last`, like PHP's `createUsing`, without the stray space when one is missing (`''` when
/// both are). Same as `Profile::name`, which U4 implements.
fn full_name(profile: &Profile) -> String {
    [profile.first_name.as_deref(), profile.last_name.as_deref()]
        .into_iter()
        .flatten()
        .filter(|part| !part.is_empty())
        .collect::<Vec<_>>()
        .join(" ")
}
