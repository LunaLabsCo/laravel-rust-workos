//! `WorkosApiStore` (U4): the cache keeps `find` off the WorkOS API.
//!
//! `Counting` stands in for `testing::FakeWorkos` (U2, built in parallel); switch to it once it
//! serves `GET /user_management/users/{id}`.
#![cfg(feature = "store-workos")]

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use bytes::Bytes;
use laravel::Application;
use laravel::config::Env;
use laravel_workos::client::{Workos, workos_client_with};
use laravel_workos::store::{Profile, UserStore, WorkosApiStore};
use workos::transport::{HttpRequest, HttpResponse, HttpTransport, TransportError};

const TTL: Duration = Duration::from_secs(300);

/// Serves `GET /user_management/users/{id}` from a list of known users and counts the calls.
#[derive(Default)]
struct Counting {
    users: Mutex<Vec<serde_json::Value>>,
    calls: AtomicUsize,
    fail: std::sync::atomic::AtomicBool,
}

impl Counting {
    fn calls(&self) -> usize {
        self.calls.load(Ordering::SeqCst)
    }
}

#[async_trait]
impl HttpTransport for Counting {
    async fn execute(&self, req: HttpRequest) -> Result<HttpResponse, TransportError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        let id = req.url.rsplit('/').next().unwrap_or_default().to_owned();
        let json = |status: u16, body: serde_json::Value| HttpResponse {
            status: http::StatusCode::from_u16(status).unwrap(),
            headers: http::HeaderMap::new(),
            body: Bytes::from(body.to_string()),
        };
        if self.fail.load(Ordering::SeqCst) {
            return Ok(json(
                400,
                serde_json::json!({"code": "bad", "message": "nope"}),
            ));
        }
        let found = self
            .users
            .lock()
            .unwrap()
            .iter()
            .find(|u| u["id"] == id)
            .cloned();
        Ok(match found {
            Some(user) => json(200, user),
            None => json(
                404,
                serde_json::json!({"code": "entity_not_found", "message": "not found"}),
            ),
        })
    }
}

fn user_json(id: &str, email: &str) -> serde_json::Value {
    serde_json::json!({
        "object": "user", "id": id, "email": email, "email_verified": true,
        "first_name": "Taylor", "last_name": "Otwell", "profile_picture_url": null,
        "last_sign_in_at": null, "external_id": null, "metadata": {}, "locale": null,
        "created_at": "2026-01-01T00:00:00.000Z", "updated_at": "2026-01-01T00:00:00.000Z"
    })
}

fn store(fake: &Arc<Counting>) -> WorkosApiStore {
    let client = workos_client_with(
        "sk_test",
        "client_test",
        "https://api.workos.com",
        fake.clone(),
    );
    WorkosApiStore::new(Workos::from_client(client), TTL)
}

fn create() -> Application {
    Application::configure()
        .replace_env(Env::default())
        .create()
}

#[laravel::test(app = create)]
async fn find_calls_the_api_once_per_ttl(app: Application) {
    let fake = Arc::new(Counting::default());
    fake.users
        .lock()
        .unwrap()
        .push(user_json("user_1", "taylor@example.com"));
    let store = store(&fake);
    let id = "user_1".to_owned();

    for _ in 0..5 {
        let user = store.find(&id).await.unwrap().expect("found");
        assert_eq!(user.email, "taylor@example.com");
        assert_eq!(user.name.as_deref(), Some("Taylor Otwell"));
    }
    assert_eq!(
        fake.calls(),
        1,
        "one API call for five lookups within the TTL"
    );

    app.travel(TTL - Duration::from_secs(1));
    store.find(&id).await.unwrap();
    assert_eq!(fake.calls(), 1, "still cached just before the TTL");

    app.travel(Duration::from_secs(2));
    store.find(&id).await.unwrap();
    store.find_by_workos_id("user_1").await.unwrap();
    assert_eq!(fake.calls(), 2, "one more call once the TTL has passed");
}

#[laravel::test(app = create)]
async fn unknown_user_is_none_and_cached(_app: Application) {
    let fake = Arc::new(Counting::default());
    let store = store(&fake);

    assert_eq!(store.find(&"user_gone".to_owned()).await.unwrap(), None);
    assert_eq!(store.find(&"user_gone".to_owned()).await.unwrap(), None);
    assert_eq!(fake.calls(), 1, "a 404 is cached too");
}

#[laravel::test(app = create)]
async fn api_errors_are_returned_and_not_cached(_app: Application) {
    let fake = Arc::new(Counting::default());
    fake.fail.store(true, Ordering::SeqCst);
    let store = store(&fake);

    let error = store.find(&"user_1".to_owned()).await.expect_err("a 400");
    assert_eq!(error.status(), 400);
    let _ = store
        .find(&"user_1".to_owned())
        .await
        .expect_err("still a 400");
    assert_eq!(fake.calls(), 2, "errors are not cached");
}

#[laravel::test(app = create)]
async fn sync_creates_once_then_updates_and_primes_the_cache(app: Application) {
    let fake = Arc::new(Counting::default());
    let store = store(&fake);
    let profile: Profile =
        serde_json::from_value::<workos::User>(user_json("user_1", "old@example.com"))
            .map(Profile::from)
            .unwrap();

    let created = store.sync(&profile).await.unwrap();
    assert!(
        created.was_created(),
        "first sight of the user: Created (UserRegistered)"
    );
    assert_eq!(created.user().email, "old@example.com");

    let found = store.find(&"user_1".to_owned()).await.unwrap();
    assert_eq!(found.as_ref(), Some(created.user()));
    assert_eq!(
        fake.calls(),
        0,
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
    assert_eq!(fake.calls(), 0);
}
