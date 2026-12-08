//! `SESSION_DRIVER=database` with a store whose user IDs are strings (`MemoryStore` here, and
//! `WorkosApiStore`: WorkOS user IDs like `user_01…`). The framework's `sessions` table has a
//! `BIGINT` `user_id`, which PostgreSQL and MySQL refuse a string for, so the session write after
//! the callback fails. Sqlite accepts anything, so the default row can't see the failure; the
//! real-database CI rows (`DB_URL`, or `WORKOS_TEST_DATABASE_URL` locally) do.

#![cfg(all(
    any(feature = "store-db", feature = "store-model"),
    feature = "testing",
    feature = "session-laravel"
))]

use laravel::Application;
use laravel::auth::{Auth, Authenticate};
use laravel::db::Migrations;
use laravel::testing::MakesHttpRequests;
use laravel_workos::WithWorkos;
use laravel_workos::store::{MemoryStore, WorkosUser};
use laravel_workos::testing::{FakeWorkos, TestWorkos, profile, sign_in};

laravel::db::migrations!(fn framework_sessions = "tests/fixtures/migrations/framework_sessions");
laravel::db::migrations!(fn string_sessions = "tests/fixtures/migrations/string_sessions");

fn database_url() -> String {
    ["WORKOS_TEST_DATABASE_URL", "DB_URL"]
        .into_iter()
        .find_map(|name| std::env::var(name).ok().filter(|url| !url.is_empty()))
        .unwrap_or_else(|| "sqlite::memory:".to_owned())
}

fn is_sqlite() -> bool {
    database_url().starts_with("sqlite")
}

async fn dashboard(auth: Auth<WorkosUser>) -> laravel::Result<String> {
    let user = auth.user().await?.expect("Authenticate let a user through");
    Ok(format!("dashboard for {}", user.email))
}

fn app(migrations: Migrations) -> Application {
    let fake = FakeWorkos::new("client_test").user(profile("user_01", "taylor@example.com"));
    let builder = Application::configure()
        .for_testing(env!("CARGO_MANIFEST_DIR"))
        .with_env(
            "APP_KEY",
            "base64:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
        )
        .with_env("WORKOS_CLIENT_ID", "client_test")
        .with_env("WORKOS_API_KEY", "sk_test_123")
        .with_env("WORKOS_REDIRECT_URL", "http://localhost/workos/callback")
        .with_env("DATABASE_URL", database_url())
        .with_env("SESSION_DRIVER", "database")
        .with_migrations(migrations)
        .refresh_database()
        .with_workos::<MemoryStore>()
        .with_routing(|routing, _| {
            routing.web(|r| {
                r.get("/dashboard", dashboard).middleware(Authenticate);
            });
        });
    TestWorkos::install(builder, &fake).create()
}

fn with_string_user_ids() -> Application {
    app(string_sessions())
}

fn with_the_framework_table() -> Application {
    app(framework_sessions())
}

#[laravel::test(app = with_string_user_ids)]
async fn a_string_user_id_column_holds_workos_user_ids(app: Application) {
    let signed_in = sign_in(&app, "user_01").await;
    signed_in.assert_redirect();

    app.get("/dashboard")
        .with_cookies_from(&signed_in)
        .await
        .assert_ok()
        .assert_see("dashboard for taylor@example.com");
    let stored = laravel::db::table("sessions")
        .filter(laravel::db::col("user_id").eq("user_01"))
        .count()
        .await
        .unwrap();
    assert_eq!(stored, 1);
}

#[laravel::test(app = with_the_framework_table)]
async fn the_framework_bigint_user_id_refuses_workos_user_ids(app: Application) {
    let signed_in = sign_in(&app, "user_01").await;
    if is_sqlite() {
        // Sqlite stores the text in the integer column: the failure needs a real database.
        signed_in.assert_redirect();
        return;
    }
    signed_in.assert_server_error();
}
