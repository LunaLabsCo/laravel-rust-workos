//! `DbStore` against a real database: sqlite in memory by default. The postgres and mysql rows
//! set `WORKOS_TEST_DATABASE_URL` or `DB_URL` (CI's name).

#![cfg(feature = "store-db")]

use std::sync::Arc;

use laravel::Application;
use laravel::auth::UserProvider;
use laravel::db::{self, Migrations, values};
use laravel::foundation::ApplicationBuilder;
use laravel_workos::store::{DbStore, DbUser, Profile, Synced, UserStore, Users};
use serde_json::json;

fn database_url() -> String {
    ["WORKOS_TEST_DATABASE_URL", "DB_URL"]
        .into_iter()
        .find_map(|name| std::env::var(name).ok().filter(|url| !url.is_empty()))
        .unwrap_or_else(|| "sqlite::memory:".to_owned())
}

fn configure(migrations: Migrations) -> ApplicationBuilder {
    Application::configure()
        .for_testing(env!("CARGO_MANIFEST_DIR"))
        .with_env("DATABASE_URL", database_url())
        .with_migrations(migrations)
        .refresh_database()
}

fn app() -> Application {
    configure(DbStore::migrations()).create()
}

laravel::db::migrations!(fn app_users_table = "tests/fixtures/migrations/existing_users");

/// An app that already has a `users` table (with a `password` column) before ours runs.
fn app_with_existing_users_table() -> Application {
    let mut migrations = app_users_table();
    migrations.add(DbStore::migrations());
    configure(migrations).create()
}

fn profile(workos_id: &str, email: &str, avatar: Option<&str>) -> Profile {
    serde_json::from_value(json!({
        "workos_id": workos_id,
        "email": email,
        "email_verified": true,
        "first_name": "Taylor",
        "last_name": "Otwell",
        "avatar_url": avatar,
        "updated_at": "2026-12-07T00:00:00Z",
    }))
    .unwrap()
}

#[laravel::test(app = app)]
async fn sync_creates_a_user_like_php() {
    let synced = DbStore
        .sync(&profile("user_01", "taylor@example.com", None))
        .await
        .unwrap();

    assert!(synced.was_created());
    let user = synced.into_user();
    assert_eq!(user.workos_id, "user_01");
    assert_eq!(user.name, "Taylor Otwell");
    assert_eq!(user.email, "taylor@example.com");
    assert_eq!(user.avatar, "", "PHP stores '' when there is no avatar");
    assert!(user.email_verified_at.is_some(), "PHP sets it at creation");

    let stored = DbStore.find(&user.id).await.unwrap().expect("stored");
    assert_eq!(stored.id, user.id);
    assert_eq!(stored.workos_id, user.workos_id);
    assert_eq!(stored.name, user.name);
    assert_eq!(stored.avatar, "");
    assert!(stored.email_verified_at.is_some());
}

#[laravel::test(app = app)]
async fn sync_updates_only_the_avatar_of_an_existing_user() {
    let created = DbStore
        .sync(&profile("user_01", "taylor@example.com", None))
        .await
        .unwrap()
        .into_user();

    let mut changed = profile(
        "user_01",
        "new@example.com",
        Some("https://example.com/a.jpg"),
    );
    changed.first_name = Some("Someone".to_owned());
    let synced = DbStore.sync(&changed).await.unwrap();

    assert!(matches!(synced, Synced::Existing(_)));
    let user = synced.into_user();
    assert_eq!(user.id, created.id);
    assert_eq!(user.avatar, "https://example.com/a.jpg");
    assert_eq!(user.name, "Taylor Otwell", "PHP keeps the local name");
    assert_eq!(
        user.email, "taylor@example.com",
        "PHP keeps the local email"
    );

    let stored = DbStore
        .find_by_workos_id("user_01")
        .await
        .unwrap()
        .expect("stored");
    assert_eq!(stored, user);

    let count = db::table("users").count().await.unwrap();
    assert_eq!(count, 1);
}

#[laravel::test(app = app)]
async fn finds_by_id_and_workos_id() {
    let a = DbStore
        .sync(&profile("user_a", "a@example.com", None))
        .await
        .unwrap()
        .into_user();
    let b = DbStore
        .sync(&profile(
            "user_b",
            "b@example.com",
            Some("https://example.com/b.jpg"),
        ))
        .await
        .unwrap()
        .into_user();

    assert_eq!(DbStore.find(&a.id).await.unwrap(), Some(a.clone()));
    assert_eq!(DbStore.find(&b.id).await.unwrap(), Some(b.clone()));
    assert_eq!(DbStore.find(&(b.id + 100)).await.unwrap(), None);
    assert_eq!(DbStore.find_by_workos_id("user_b").await.unwrap(), Some(b));
    assert_eq!(
        DbStore.find_by_workos_id("user_missing").await.unwrap(),
        None
    );

    let users = Users::new(Arc::new(DbStore));
    assert_eq!(UserProvider::find(&users, &a.id).await.unwrap(), Some(a));
}

#[laravel::test(app = app)]
async fn workos_id_is_unique() {
    DbStore
        .sync(&profile("user_01", "one@example.com", None))
        .await
        .unwrap();

    let error = db::table("users")
        .insert(values! {
            name: "Dup",
            email: "two@example.com",
            workos_id: "user_01",
            avatar: "",
        })
        .await
        .unwrap_err();
    assert!(db::is_unique_violation(&error), "{error:?}");
}

#[laravel::test(app = app)]
async fn an_email_clash_is_an_error_not_a_match() {
    DbStore
        .sync(&profile("user_01", "taylor@example.com", None))
        .await
        .unwrap();

    let error = DbStore
        .sync(&profile("user_02", "taylor@example.com", None))
        .await
        .unwrap_err();
    assert!(db::is_unique_violation(&error), "{error:?}");
    assert_eq!(DbStore.find_by_workos_id("user_02").await.unwrap(), None);
}

#[laravel::test(app = app)]
async fn a_row_inserted_by_a_concurrent_sign_in_is_reused() {
    // The other callback won the race between our lookup and our insert: simulate its row.
    let id = db::table("users")
        .insert_get_id(
            values! {
                name: "Taylor Otwell",
                email: "taylor@example.com",
                workos_id: "user_01",
                avatar: "",
            },
            "id",
        )
        .await
        .unwrap();

    let user: DbUser = DbStore
        .sync(&profile(
            "user_01",
            "taylor@example.com",
            Some("https://example.com/a.jpg"),
        ))
        .await
        .unwrap()
        .into_user();
    assert_eq!(user.id, id);
    assert_eq!(user.avatar, "https://example.com/a.jpg");
}

#[laravel::test(app = app_with_existing_users_table)]
async fn the_migration_extends_an_existing_users_table() {
    // A password user from before WorkOS: NULL workos_id and avatar still load.
    let id = db::table("users")
        .insert_get_id(
            values! { name: "Old", email: "old@example.com", password: "hash" },
            "id",
        )
        .await
        .unwrap();
    let old = DbStore.find(&id).await.unwrap().expect("old user");
    assert_eq!(old.workos_id, "");
    assert_eq!(old.avatar, "");
    assert_eq!(old.email_verified_at, None);

    // Our columns exist, with the unique index on workos_id.
    let synced = DbStore
        .sync(&profile(
            "user_01",
            "new@example.com",
            Some("https://example.com/a.jpg"),
        ))
        .await
        .unwrap();
    assert!(synced.was_created());
    let error = db::table("users")
        .insert(values! { name: "Dup", email: "dup@example.com", workos_id: "user_01" })
        .await
        .unwrap_err();
    assert!(db::is_unique_violation(&error), "{error:?}");
}

/// `with_workos::<DbStore>()` registers `DbStore`'s migration through `UserStore::migrations`.
fn app_via_provider() -> Application {
    use laravel_workos::WithWorkos;
    Application::configure()
        .for_testing(env!("CARGO_MANIFEST_DIR"))
        .with_env("DATABASE_URL", database_url())
        .with_workos::<DbStore>()
        .refresh_database()
        .create()
}

#[laravel::test(app = app_via_provider)]
async fn with_workos_registers_the_users_migration() {
    let synced = DbStore
        .sync(&profile("user_01", "taylor@example.com", None))
        .await
        .unwrap();
    assert!(synced.was_created());
    assert_eq!(db::table("users").count().await.unwrap(), 1);
}

/// An app that compiles `store-db` (feature unification) but uses another store.
#[cfg(feature = "store-memory")]
fn app_with_another_store() -> Application {
    use laravel_workos::WithWorkos;
    Application::configure()
        .for_testing(env!("CARGO_MANIFEST_DIR"))
        .with_env("DATABASE_URL", "sqlite::memory:")
        .with_workos::<laravel_workos::store::MemoryStore>()
        .refresh_database()
        .create()
}

#[cfg(feature = "store-memory")]
#[laravel::test(app = app_with_another_store)]
async fn another_store_does_not_get_the_users_migration() {
    assert!(
        db::table("users").count().await.is_err(),
        "no `users` table: only the app's store is migrated"
    );
}
