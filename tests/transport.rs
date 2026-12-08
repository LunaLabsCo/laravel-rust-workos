//! The SDK goes through Laravel's HTTP client (ported from the probe `pkg-workos`).
use laravel::Application;
use laravel::config::Env;
use laravel::http::client;
use laravel_workos::Error;
use laravel_workos::client::workos_client;
use serde_json::json;

fn create() -> Application {
    Application::configure()
        .replace_env(Env::default())
        .create()
}

#[laravel::test(app = create)]
async fn laravel_fake_intercepts_workos_sdk_calls(_app: Application) {
    let http = client::fake()
        .with(
            "api.workos.com/*",
            json!({
                "object": "user", "id": "user_01", "email": "taylor@example.com",
                "email_verified": true, "first_name": "Taylor", "last_name": "Otwell",
                "profile_picture_url": null, "last_sign_in_at": null, "external_id": null,
                "metadata": {}, "locale": null,
                "created_at": "2026-01-01T00:00:00.000Z", "updated_at": "2026-01-01T00:00:00.000Z"
            }),
        )
        .prevent_stray_requests();
    let workos = workos_client("sk_test_123", "client_123", "https://api.workos.com");

    let user = workos
        .user_management()
        .get_user("user_01")
        .await
        .expect("the faked user decodes");

    assert_eq!(user.id, "user_01");
    assert_eq!(user.email, "taylor@example.com");
    http.assert_sent(|request| request.url().ends_with("/user_management/users/user_01"));
    http.assert_sent(|request| request.has_header("authorization", "Bearer sk_test_123"));
}

#[test]
fn workos_call_outside_an_application_context_is_an_error_not_a_panic() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let started = std::time::Instant::now();

    let result = runtime.block_on(async {
        let workos = workos_client("sk_test_123", "client_123", "https://api.workos.com");
        workos.user_management().get_user("user_01").await
    });

    let error = Error::from(result.expect_err("no application context"));
    assert!(
        matches!(error, Error::OutsideApplication(_)),
        "got {error:?}"
    );
    assert!(
        error
            .to_string()
            .contains("outside a Laravel Rust application context"),
        "got {error}"
    );
    // `TransportErrorKind::Other` is not retried, so there is no backoff sleep.
    assert!(started.elapsed() < std::time::Duration::from_secs(1));
}
