//! U6: logout ends the local session and sends the browser to WorkOS's logout URL (Q17).
#![cfg(all(feature = "testing", feature = "session-laravel"))]

use laravel::Application;
use laravel::auth::Authenticate;
use laravel::config::Env;
use laravel::foundation::ApplicationBuilder;
use laravel::testing::{MakesHttpRequests, TestRequest, TestResponse};
use laravel_workos::WithWorkos;
use laravel_workos::events::SignedOut;
use laravel_workos::session::{SESSION_KEY, TokenSet};
use laravel_workos::store::MemoryStore;
use laravel_workos::testing::{
    FakeWorkos, Outcome, TestWorkos, TokenBuilder, profile, session_with_tokens,
};

const CLIENT: &str = "client_test";
const LOGOUT_URL: &str = "https://api.workos.com/user_management/sessions/logout";

fn builder(vars: &[(&str, &str)]) -> ApplicationBuilder {
    let fake = FakeWorkos::new(CLIENT).user(profile("user_01", "taylor@example.com"));
    let mut env = Env::default();
    let mut all = vec![
        (
            "APP_KEY",
            "base64:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
        ),
        ("WORKOS_CLIENT_ID", CLIENT),
        ("WORKOS_API_KEY", "sk_test_123"),
        ("WORKOS_REDIRECT_URL", "http://localhost/workos/callback"),
    ];
    all.extend_from_slice(vars);
    env.set(
        all.into_iter()
            .map(|(key, value)| (key.to_owned(), value.to_owned()))
            .collect(),
    );
    let builder = Application::configure()
        .replace_env(env)
        .with_workos::<MemoryStore>()
        .with_routing(|routing, _| {
            routing.web(|r| {
                r.get("/dashboard", || async { "dashboard" })
                    .middleware(Authenticate);
            });
        });
    TestWorkos::install(builder, &fake)
}

fn create() -> Application {
    builder(&[]).create()
}

fn create_with_logout_redirect() -> Application {
    builder(&[("WORKOS_LOGOUT_REDIRECT", "/goodbye")]).create()
}

fn create_with_revoke() -> Application {
    builder(&[("WORKOS_LOGOUT", "revoke")]).create()
}

fn create_with_revoke_and_redirect() -> Application {
    builder(&[
        ("WORKOS_LOGOUT", "revoke"),
        ("WORKOS_LOGOUT_REDIRECT", "/goodbye"),
    ])
    .create()
}

/// Logs in through login + callback; returns the callback response, for its cookies.
async fn signed_in(app: &Application) -> TestResponse {
    let callback = laravel_workos::testing::sign_in(app, "user_01").await;
    callback.assert_authenticated();
    callback
}

/// `POST /workos/logout` as a same-origin browser form.
fn logout(app: &Application) -> TestRequest {
    app.post("/workos/logout")
        .header("sec-fetch-site", "same-origin")
}

#[track_caller]
fn assert_logout_url(response: &TestResponse, session_id: &str, return_to: Option<&str>) {
    response.assert_status(302);
    let location = response.header("location").expect("location");
    assert!(location.starts_with(LOGOUT_URL), "{location}");
    let url = url::Url::parse(location).expect("url");
    let query: std::collections::HashMap<String, String> = url.query_pairs().into_owned().collect();
    assert_eq!(query["session_id"], session_id);
    assert_eq!(query.get("return_to").map(String::as_str), return_to);
}

#[laravel::test(app = create)]
async fn logout_ends_the_local_session_and_redirects_to_workos(app: Application) {
    let events = laravel::event::fake();
    let session = signed_in(&app).await;

    let response = logout(&app).with_cookies_from(&session).await;

    assert_logout_url(&response, "session_test", None);
    response.assert_guest();
    response.assert_session_missing(SESSION_KEY);
    let signed_out = events.dispatched::<SignedOut>();
    assert_eq!(signed_out.len(), 1);
    assert_eq!(signed_out[0].workos_id, "user_01");
    assert_eq!(signed_out[0].session_id, "session_test");

    // The logout persists.
    app.get("/dashboard")
        .with_cookies_from(&response)
        .await
        .assert_redirect_to("/workos/login");
}

#[laravel::test(app = create_with_logout_redirect)]
async fn logout_returns_to_the_absolute_logout_redirect(app: Application) {
    let session = signed_in(&app).await;
    let response = logout(&app).with_cookies_from(&session).await;
    assert_logout_url(&response, "session_test", Some("http://localhost/goodbye"));
}

#[laravel::test(app = create)]
async fn an_expired_token_still_ends_the_workos_session(app: Application) {
    // PHP skips the WorkOS logout when the access token has expired; the SDK still accepts it.
    let tokens = FakeWorkos::current().await.issue(
        TokenBuilder::new("user_01")
            .session("session_expired")
            .expired(),
    );
    let response = logout(&app)
        .with_session(session_with_tokens(&tokens))
        .await;
    assert_logout_url(&response, "session_expired", None);
}

#[laravel::test(app = create)]
async fn without_a_workos_session_logout_only_logs_out_locally(app: Application) {
    let events = laravel::event::fake();

    // A guest.
    logout(&app).await.assert_redirect_to("/");

    // Tokens that don't verify (PHP: `decodeAccessToken` fails) and don't refresh: the session
    // middleware logs out and redirects to `/` before the route runs. (Tokens that do refresh
    // become a WorkOS session again, which the route then ends at WorkOS.)
    let forged = TokenSet::new("not.a.jwt", "refresh_x");
    FakeWorkos::current()
        .await
        .next_refresh(Outcome::InvalidGrant);
    logout(&app)
        .with_session(session_with_tokens(&forged))
        .await
        .assert_redirect_to("/")
        .assert_session_missing(SESSION_KEY);

    assert!(events.dispatched::<SignedOut>().is_empty());
}

#[laravel::test(app = create_with_logout_redirect)]
async fn without_a_workos_session_logout_goes_to_the_logout_redirect(app: Application) {
    logout(&app)
        .await
        .assert_redirect_to("http://localhost/goodbye");
}

#[laravel::test(app = create)]
async fn an_inertia_logout_gets_a_409_location(app: Application) {
    let session = signed_in(&app).await;
    let response = logout(&app)
        .header("x-inertia", "true")
        .with_cookies_from(&session)
        .await;
    response.assert_status(409);
    response.assert_header_contains("x-inertia-location", LOGOUT_URL);
    response.assert_guest();
}

#[laravel::test(app = create)]
async fn logout_is_post_only(app: Application) {
    // It sits in the `web` group, so `PreventRequestForgery` guards it in a real browser (the test
    // client passes that check); a GET can't log anyone out.
    app.get("/workos/logout").await.assert_status(405);
}

// `WORKOS_LOGOUT=revoke`: an API call ends the WorkOS session; the browser never visits WorkOS.

const REVOKE: &str = "/user_management/sessions/revoke";

#[laravel::test(app = create_with_revoke)]
async fn revoke_ends_the_workos_session_with_an_api_call(app: Application) {
    let events = laravel::event::fake();
    let fake = FakeWorkos::current().await;
    let session = signed_in(&app).await;

    let response = logout(&app).with_cookies_from(&session).await;

    response.assert_redirect_to("/");
    response.assert_guest();
    response.assert_session_missing(SESSION_KEY);
    let revokes: Vec<_> = fake
        .requests()
        .into_iter()
        .filter(|request| request.method == http::Method::POST && request.path == REVOKE)
        .collect();
    assert_eq!(revokes.len(), 1);
    assert_eq!(
        revokes[0].body.as_ref().expect("a body")["session_id"],
        "session_test"
    );
    let signed_out = events.dispatched::<SignedOut>();
    assert_eq!(signed_out.len(), 1);
    assert_eq!(signed_out[0].session_id, "session_test");
}

#[laravel::test(app = create_with_revoke_and_redirect)]
async fn revoke_returns_to_the_logout_redirect(app: Application) {
    let session = signed_in(&app).await;
    logout(&app)
        .with_cookies_from(&session)
        .await
        .assert_redirect_to("http://localhost/goodbye")
        .assert_guest();
}

#[laravel::test(app = create_with_revoke)]
async fn revoke_logs_out_locally_even_when_workos_is_down(app: Application) {
    let events = laravel::event::fake();
    let session = signed_in(&app).await;
    FakeWorkos::current()
        .await
        .next_revoke(Outcome::ServerError);

    let response = logout(&app).with_cookies_from(&session).await;

    response.assert_redirect_to("/");
    response.assert_guest();
    response.assert_session_missing(SESSION_KEY);
    assert_eq!(events.dispatched::<SignedOut>().len(), 1);
}

#[laravel::test(app = create_with_revoke)]
async fn an_inertia_revoke_logout_is_a_plain_redirect(app: Application) {
    let session = signed_in(&app).await;
    logout(&app)
        .header("x-inertia", "true")
        .with_cookies_from(&session)
        .await
        .assert_redirect_to("/")
        .assert_guest();
}
