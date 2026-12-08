//! `WorkosApiStore` (U4): the cache keeps `find` off the WorkOS API. `FakeWorkos` (the `testing`
//! kit) serves the users and counts the calls.
#![cfg(all(feature = "store-workos", feature = "testing"))]

use std::time::Duration;

use http::Method;
use laravel::Application;
use laravel::config::Env;
use laravel::http::client;
use laravel_workos::client::{LaravelTransport, Workos, workos_client_with};
use laravel_workos::config::WorkosConfig;
use laravel_workos::store::{Profile, UserStore, WorkosApiStore};
use laravel_workos::testing::{FakeWorkos, profile};

const TTL: Duration = Duration::from_secs(300);

fn taylor(email: &str) -> Profile {
    let mut taylor = profile("user_1", email);
    taylor.first_name = Some("Taylor".into());
    taylor.last_name = Some("Otwell".into());
    taylor
}

fn store(fake: &FakeWorkos) -> WorkosApiStore {
    let workos = fake.workos(&WorkosConfig::default()).expect("workos");
    WorkosApiStore::new(workos, TTL)
}

/// How many `GET /user_management/users/{id}` calls the fake served.
fn calls(fake: &FakeWorkos, id: &str) -> usize {
    fake.count(Method::GET, &format!("/user_management/users/{id}"))
}

fn create() -> Application {
    Application::configure()
        .replace_env(Env::default())
        .create()
}

#[laravel::test(app = create)]
async fn find_calls_the_api_once_per_ttl(app: Application) {
    let fake = FakeWorkos::new("client_test").user(taylor("taylor@example.com"));
    let store = store(&fake);
    let id = "user_1".to_owned();

    for _ in 0..5 {
        let user = store.find(&id).await.unwrap().expect("found");
        assert_eq!(user.email, "taylor@example.com");
        assert_eq!(user.name.as_deref(), Some("Taylor Otwell"));
    }
    assert_eq!(
        calls(&fake, "user_1"),
        1,
        "one API call for five lookups within the TTL"
    );

    app.travel(TTL - Duration::from_secs(1));
    store.find(&id).await.unwrap();
    assert_eq!(
        calls(&fake, "user_1"),
        1,
        "still cached just before the TTL"
    );

    app.travel(Duration::from_secs(2));
    store.find(&id).await.unwrap();
    store.find_by_workos_id("user_1").await.unwrap();
    assert_eq!(
        calls(&fake, "user_1"),
        2,
        "one more call once the TTL has passed"
    );
}

#[laravel::test(app = create)]
async fn unknown_user_is_none_and_cached(_app: Application) {
    let fake = FakeWorkos::new("client_test");
    let store = store(&fake);

    assert_eq!(store.find(&"user_gone".to_owned()).await.unwrap(), None);
    assert_eq!(store.find(&"user_gone".to_owned()).await.unwrap(), None);
    assert_eq!(calls(&fake, "user_gone"), 1, "a 404 is cached too");
}

#[laravel::test(app = create)]
async fn a_bad_api_key_is_a_server_error_and_not_cached(_app: Application) {
    // WorkOS answers a bad API key with a 401. That's our misconfiguration, not the browser's
    // fault, so the request fails with a 500 rather than a 4xx.
    let http = client::fake().with(
        "api.workos.com/*",
        client::response()
            .status(401)
            .json(serde_json::json!({ "code": "unauthorized", "message": "Invalid API key" })),
    );
    let workos = Workos::from_client(workos_client_with(
        "sk_test_wrong",
        "client_test",
        "https://api.workos.com",
        std::sync::Arc::new(LaravelTransport),
    ));
    let store = WorkosApiStore::new(workos, TTL);

    let error = store.find(&"user_1".to_owned()).await.expect_err("a 401");
    assert_eq!(error.status(), 500);
    let _ = store
        .find(&"user_1".to_owned())
        .await
        .expect_err("still a 401");
    http.assert_sent_count(2);
}

#[laravel::test(app = create)]
async fn sync_creates_once_then_updates_and_primes_the_cache(app: Application) {
    let fake = FakeWorkos::new("client_test");
    let store = store(&fake);
    let profile = taylor("old@example.com");

    let created = store.sync(&profile).await.unwrap();
    assert!(
        created.was_created(),
        "first sight of the user: Created (UserRegistered)"
    );
    assert_eq!(created.user().email, "old@example.com");

    let found = store.find(&"user_1".to_owned()).await.unwrap();
    assert_eq!(found.as_ref(), Some(created.user()));
    assert!(
        fake.requests().is_empty(),
        "sync primes the cache, so the next request makes no API call"
    );

    // A later login, after the user cache expired: Existing, with the fresh profile.
    app.travel(TTL * 3);
    let mut changed = profile.clone();
    changed.email = "new@example.com".into();
    let updated = store.sync(&changed).await.unwrap();
    assert!(
        !updated.was_created(),
        "a returning user is not registered again"
    );
    assert_eq!(updated.user().email, "new@example.com");
    assert_eq!(
        store
            .find(&"user_1".to_owned())
            .await
            .unwrap()
            .map(|u| u.email),
        Some("new@example.com".to_owned())
    );
    assert!(fake.requests().is_empty());
}
