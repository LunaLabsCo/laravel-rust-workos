//! `MemoryStore` and the `Users<S>` provider adapter (U4).
#![cfg(feature = "store-memory")]

use std::sync::Arc;

use laravel::auth::UserProvider;
use laravel_workos::store::{MemoryStore, Profile, UserStore, Users, WorkosUser};

fn profile(id: &str, email: &str, first: Option<&str>, last: Option<&str>) -> Profile {
    let mut user = workos_user(id, email);
    user.first_name = first.map(str::to_owned);
    user.last_name = last.map(str::to_owned);
    Profile::from(user)
}

fn workos_user(id: &str, email: &str) -> workos::User {
    serde_json::from_value(serde_json::json!({
        "object": "user", "id": id, "email": email, "email_verified": true,
        "first_name": null, "last_name": null, "profile_picture_url": null,
        "last_sign_in_at": null, "external_id": null, "metadata": {}, "locale": null,
        "created_at": "2026-01-01T00:00:00.000Z", "updated_at": "2026-01-01T00:00:00.000Z"
    }))
    .expect("a valid user")
}

#[test]
fn profile_name_joins_the_parts_and_skips_blanks() {
    let name = |first, last| profile("user_1", "a@example.com", first, last).name();
    assert_eq!(
        name(Some("Taylor"), Some("Otwell")),
        Some("Taylor Otwell".to_owned())
    );
    assert_eq!(name(Some("Taylor"), None), Some("Taylor".to_owned()));
    assert_eq!(name(None, Some(" Otwell ")), Some("Otwell".to_owned()));
    assert_eq!(name(Some(" "), Some("")), None);
    assert_eq!(name(None, None), None);
}

#[tokio::test]
async fn sync_creates_then_updates() {
    let store = MemoryStore::new();
    let first = profile("user_1", "old@example.com", Some("Taylor"), None);

    let created = store.sync(&first).await.unwrap();
    assert!(created.was_created());
    assert_eq!(created.user().email, "old@example.com");
    assert_eq!(created.user().name.as_deref(), Some("Taylor"));

    let mut second = first.clone();
    second.email = "new@example.com".into();
    second.last_name = Some("Otwell".into());
    second.avatar_url = Some("https://example.com/a.png".into());
    let updated = store.sync(&second).await.unwrap();
    assert!(!updated.was_created());
    let user = updated.into_user();
    assert_eq!(user.email, "new@example.com");
    assert_eq!(user.name.as_deref(), Some("Taylor Otwell"));
    assert_eq!(
        user.avatar_url.as_deref(),
        Some("https://example.com/a.png")
    );

    assert_eq!(store.all(), vec![user.clone()]);
    assert_eq!(
        store.find(&"user_1".to_owned()).await.unwrap(),
        Some(user.clone())
    );
    assert_eq!(store.find_by_workos_id("user_1").await.unwrap(), Some(user));
}

#[tokio::test]
async fn seeded_users_are_found_and_unknown_ids_are_none() {
    let store = MemoryStore::new();
    let user = WorkosUser::from(&profile("user_1", "a@example.com", None, None));
    store.seed(user.clone());

    assert_eq!(
        store.find(&"user_1".to_owned()).await.unwrap(),
        Some(user.clone())
    );
    assert_eq!(store.find(&"user_2".to_owned()).await.unwrap(), None);
    // A seeded user is not new to `sync`.
    assert!(
        !store
            .sync(&profile("user_1", "a@example.com", None, None))
            .await
            .unwrap()
            .was_created()
    );
}

#[tokio::test]
async fn users_provider_finds_through_the_store_and_ignores_passwords() {
    let store = Arc::new(MemoryStore::new());
    let user = WorkosUser::from(&profile("user_1", "a@example.com", None, None));
    store.seed(user.clone());
    let users = Users::new(Arc::clone(&store));

    assert_eq!(
        users.find(&"user_1".to_owned()).await.unwrap(),
        Some(user.clone())
    );
    assert_eq!(users.find_for_login("a@example.com").await.unwrap(), None);
    users.update_remember_token(&user, "token").await.unwrap();
    assert!(Arc::ptr_eq(users.clone().store(), &store));
}
