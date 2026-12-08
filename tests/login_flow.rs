//! U6: login → AuthKit → callback, against `FakeWorkos`, plus the route and login-page switches.
#![cfg(all(feature = "testing", feature = "session-laravel"))]

use http::Method;
use laravel::Application;
use laravel::auth::{Auth, Authenticate, RedirectIfAuthenticated};
use laravel::config::Env;
use laravel::foundation::ApplicationBuilder;
use laravel::testing::{MakesHttpRequests, TestResponse};
use laravel_workos::events::{SignedIn, UserRegistered};
use laravel_workos::session::{LOGIN_STATE_KEY, SESSION_KEY, TokenSet};
use laravel_workos::store::{MemoryStore, WorkosUser};
use laravel_workos::testing::{self, FakeWorkos, TestWorkos, profile};
use laravel_workos::{Member, WithWorkos};

const CLIENT: &str = "client_test";
const AUTHORIZE: &str = "https://api.workos.com/user_management/authorize";
const AUTHENTICATE: &str = "/user_management/authenticate";

fn env(vars: &[(&str, &str)]) -> Env {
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
    env
}

async fn dashboard(auth: Auth<WorkosUser>) -> laravel::Result<String> {
    let user = auth.user().await?.expect("Authenticate let a user through");
    Ok(format!("dashboard for {}", user.email))
}

async fn home() -> &'static str {
    "home"
}

/// Like ludus's `route.fallback(|| abort(404))`: a fallback still counts as a matched route, so
/// the session records what it serves as the previous URL.
async fn not_found() -> laravel::Result<&'static str> {
    Err(laravel::abort(404))
}

/// What Chrome DevTools requests in the background while the user is on a page.
const DEVTOOLS: &str = "/.well-known/appspecific/com.chrome.devtools.json";

fn builder(vars: &[(&str, &str)]) -> ApplicationBuilder {
    let fake = FakeWorkos::new(CLIENT)
        .user(profile("user_01", "taylor@example.com"))
        .user(profile("user_02", "abigail@example.com"));
    let builder = Application::configure()
        .replace_env(env(vars))
        .with_workos::<MemoryStore>()
        .with_routing(|routing, _| {
            routing.web(|r| {
                r.get("/", home);
                r.get("/projects", home);
                r.get("/dashboard", dashboard).middleware(Authenticate);
                r.fallback(not_found);
            });
        });
    TestWorkos::install(builder, &fake)
}

fn create() -> Application {
    builder(&[]).create()
}

/// The `state` AuthKit would echo back, read from the authorization URL.
fn state_of(login: &TestResponse) -> String {
    let location = login.header("location").expect("a redirect");
    let url = url::Url::parse(location).expect("an absolute URL");
    url.query_pairs()
        .find(|(key, _)| key == "state")
        .map(|(_, value)| value.into_owned())
        .expect("a state parameter")
}

/// Starts a login, then comes back from AuthKit as WorkOS user `code` (FakeWorkos treats the code
/// as the user ID). Returns the callback response.
async fn sign_in(app: &Application, from: Option<&TestResponse>, code: &str) -> TestResponse {
    let sign_in = testing::sign_in(app, code).header("user-agent", "TestBrowser/1.0");
    match from {
        Some(previous) => sign_in.from(previous).await,
        None => sign_in.await,
    }
}

#[laravel::test(app = create)]
async fn login_redirects_to_authkit_with_pkce_and_stores_the_state(app: Application) {
    let response = app.get("/workos/login").await;

    response.assert_status(302);
    let location = response.header("location").expect("location");
    assert!(location.starts_with(AUTHORIZE), "{location}");
    let url = url::Url::parse(location).expect("url");
    let query: std::collections::HashMap<String, String> = url.query_pairs().into_owned().collect();
    assert_eq!(query["client_id"], CLIENT);
    assert_eq!(query["provider"], "authkit");
    assert_eq!(query["response_type"], "code");
    assert_eq!(query["redirect_uri"], "http://localhost/workos/callback");
    assert_eq!(query["code_challenge_method"], "S256");
    assert!(!query["code_challenge"].is_empty());
    assert!(!query.contains_key("screen_hint"));

    let state = state_of(&response);
    response.assert_session_where::<serde_json::Value>(LOGIN_STATE_KEY, |stored| {
        stored["state"] == state.as_str()
            && stored["code_verifier"]
                .as_str()
                .is_some_and(|v| !v.is_empty())
    });
}

#[laravel::test(app = create)]
async fn login_passes_the_hints_through_and_nothing_else(app: Application) {
    // With `signin`, `connection_id` is an allow-listed SSO button instead, a `404` by default
    // (tests/signin_orgs_sso.rs).
    let connection = if cfg!(feature = "signin") {
        ""
    } else {
        "&connection_id=conn_1"
    };
    let response = app
        .get(format!("/workos/login?screen_hint=sign-up&login_hint=taylor%40example.com&domain_hint=example.com&organization_id=org_01&redirect_uri=https://evil.test{connection}"))
        .await;

    let location = response.header("location").expect("location");
    let url = url::Url::parse(location).expect("url");
    let query: std::collections::HashMap<String, String> = url.query_pairs().into_owned().collect();
    assert_eq!(query["screen_hint"], "sign-up");
    assert_eq!(query["login_hint"], "taylor@example.com");
    assert_eq!(query["domain_hint"], "example.com");
    assert_eq!(query["organization_id"], "org_01");
    assert_eq!(query["redirect_uri"], "http://localhost/workos/callback");
    assert!(!query.contains_key("connection_id"));
}

#[laravel::test(app = create)]
async fn an_inertia_login_gets_a_409_location(app: Application) {
    let response = app.get("/workos/login").header("x-inertia", "true").await;
    response.assert_status(409);
    response.assert_header_contains("x-inertia-location", AUTHORIZE);
}

#[laravel::test(app = create)]
async fn a_guest_is_sent_to_login_and_comes_back_signed_in(app: Application) {
    let events = laravel::event::fake();
    let fake = FakeWorkos::current().await;

    // A guest on an `Authenticate` route goes to our login page.
    let guest = app.get("/dashboard").await;
    guest.assert_redirect_to("/workos/login");

    // AuthKit sends them back; the callback returns them to the page they wanted.
    let callback = sign_in(&app, Some(&guest), "user_01").await;
    callback.assert_status(302);
    let to = callback.header("location").expect("location");
    assert!(to.ends_with("/dashboard"), "{to}");
    let taylor: WorkosUser = serde_json::from_value(serde_json::json!({
        "id": "user_01", "email": "taylor@example.com", "name": null,
        "avatar_url": null, "email_verified": true,
    }))
    .expect("user");
    callback.assert_authenticated_as(&taylor);
    callback.assert_session_missing(LOGIN_STATE_KEY);
    callback.assert_session_where::<TokenSet>(SESSION_KEY, |tokens| {
        !tokens.access_token.expose().is_empty()
            && tokens.refresh_token.expose().starts_with("refresh_fake_")
    });

    // The login persists: the next request is signed in.
    app.get("/dashboard")
        .with_cookies_from(&callback)
        .await
        .assert_ok()
        .assert_see("dashboard for taylor@example.com");

    // The code exchange carried PKCE and the Radar fields.
    let exchange = fake
        .requests()
        .into_iter()
        .find(|request| request.method == Method::POST && request.path == AUTHENTICATE)
        .and_then(|request| request.body)
        .expect("a code exchange");
    assert_eq!(exchange["grant_type"], "authorization_code");
    assert_eq!(exchange["code"], "user_01");
    assert!(
        exchange["code_verifier"]
            .as_str()
            .is_some_and(|v| v.len() >= 43)
    );
    assert_eq!(exchange["user_agent"], "TestBrowser/1.0");
    assert!(exchange["ip_address"].is_string());
    assert_eq!(exchange["client_secret"], "sk_test_123");

    let registered = events.dispatched::<UserRegistered>();
    assert_eq!(registered.len(), 1);
    assert_eq!(registered[0].workos_id, "user_01");
    assert_eq!(registered[0].email, "taylor@example.com");
    assert_eq!(registered[0].user_id, serde_json::json!("user_01"));
    let signed_in = events.dispatched::<SignedIn>();
    assert_eq!(signed_in.len(), 1);
    assert_eq!(signed_in[0].workos_id, "user_01");
    assert_eq!(signed_in[0].session_id, "session_test");
    assert_eq!(signed_in[0].user_id, Some(serde_json::json!("user_01")));
}

#[laravel::test(app = create)]
async fn a_returning_user_is_not_registered_again(app: Application) {
    let events = laravel::event::fake();

    sign_in(&app, None, "user_02").await.assert_status(302);
    sign_in(&app, None, "user_02").await.assert_status(302);

    assert_eq!(events.dispatched::<UserRegistered>().len(), 1);
    assert_eq!(events.dispatched::<SignedIn>().len(), 2);
}

#[laravel::test(app = create)]
async fn without_a_previous_page_the_callback_lands_on_home(app: Application) {
    let callback = sign_in(&app, None, "user_01").await;
    callback.assert_redirect_to("/");
}

fn create_with_home() -> Application {
    builder(&[("WORKOS_HOME", "/projects")]).create()
}

#[laravel::test(app = create_with_home)]
async fn workos_home_is_the_default_landing_page(app: Application) {
    // Coming from the app root counts as "no previous page", like PHP.
    let root = app.get("/").await;
    sign_in(&app, Some(&root), "user_01")
        .await
        .assert_redirect_to("/projects");
}

#[laravel::test(app = create)]
async fn reloading_the_login_page_does_not_loop_back_to_it(app: Application) {
    let first = app.get("/workos/login").await;
    // The session now records `/workos/login` as the previous page.
    let callback = sign_in(&app, Some(&first), "user_01").await;
    callback.assert_redirect_to("/");
}

#[laravel::test(app = create)]
async fn a_normal_page_is_where_the_callback_lands(app: Application) {
    let projects = app.get("/projects").await;
    sign_in(&app, Some(&projects), "user_01")
        .await
        .assert_redirect_to("/projects");
}

#[laravel::test(app = create_with_home)]
async fn a_background_devtools_request_is_not_where_the_callback_lands(app: Application) {
    let projects = app.get("/projects").await;
    // Chrome DevTools asks for its JSON from the open page; the fallback 404s it, but the session
    // records it as the previous URL.
    let devtools = app.get(DEVTOOLS).with_cookies_from(&projects).await;
    devtools.assert_status(404);
    devtools.assert_session_where::<String>("_previous.url", |url| url.ends_with(DEVTOOLS));

    sign_in(&app, Some(&devtools), "user_01")
        .await
        .assert_redirect_to("/projects");
}

#[laravel::test(app = create)]
async fn the_intended_page_wins_over_a_later_previous_url(app: Application) {
    // A guest on an `Authenticate` route: the session remembers `/dashboard` as intended.
    let guest = app.get("/dashboard").await;
    guest.assert_redirect_to("/workos/login");
    // Then the session records another page as the previous URL.
    let projects = app.get("/projects").with_cookies_from(&guest).await;

    let callback = sign_in(&app, Some(&projects), "user_01").await;
    let to = callback.header("location").expect("location");
    assert!(to.ends_with("/dashboard"), "{to}");
    // Used up, like `Redirect::intended`.
    callback.assert_session_missing("url.intended");
}

#[laravel::test(app = create)]
async fn a_wrong_or_missing_state_is_a_403(app: Application) {
    let login = app.get("/workos/login").await;
    let state = state_of(&login);

    for query in [
        "code=user_01&state=wrong".to_owned(),
        "code=user_01".to_owned(),
        format!("code=user_01&state[state]={state}"),
    ] {
        // Each try consumes the pending login, so start a new one.
        let login = app.get("/workos/login").await;
        app.get(format!("/workos/callback?{query}"))
            .with_cookies_from(&login)
            .await
            .assert_status(403)
            .assert_guest();
    }

    // No login in progress at all.
    app.get(format!("/workos/callback?code=user_01&state={state}"))
        .await
        .assert_status(403);
    assert_eq!(
        FakeWorkos::current()
            .await
            .count(Method::POST, AUTHENTICATE),
        0
    );
}

#[laravel::test(app = create)]
async fn the_state_is_single_use(app: Application) {
    let login = app.get("/workos/login").await;
    let state = state_of(&login);
    let url = format!("/workos/callback?code=user_01&state={state}");

    let first = app.get(&url).with_cookies_from(&login).await;
    first.assert_status(302);
    // Replaying the callback (same cookies as the first one had) finds no pending login.
    app.get(&url)
        .with_cookies_from(&first)
        .await
        .assert_status(403);
}

#[laravel::test(app = create)]
async fn a_callback_error_from_authkit_is_a_400(app: Application) {
    let login = app.get("/workos/login").await;
    let state = state_of(&login);
    app.get(format!(
        "/workos/callback?error=access_denied&error_description=cancelled&state={state}"
    ))
    .with_cookies_from(&login)
    .await
    .assert_status(400)
    .assert_guest();
}

fn create_without_users() -> Application {
    let fake = FakeWorkos::new(CLIENT);
    let builder = Application::configure()
        .replace_env(env(&[]))
        .with_workos::<MemoryStore>();
    TestWorkos::install(builder, &fake).create()
}

#[laravel::test(app = create_without_users)]
async fn a_code_workos_rejects_is_a_400(app: Application) {
    // FakeWorkos without users answers the code exchange with `400 invalid_grant`.
    let callback = sign_in(&app, None, "bad_code").await;
    callback.assert_status(400).assert_guest();
    FakeWorkos::current()
        .await
        .assert_called(Method::POST, AUTHENTICATE);
}

fn create_with_prefix() -> Application {
    builder(&[
        ("WORKOS_PREFIX", "/auth"),
        ("WORKOS_REDIRECT_URL", "http://localhost/auth/callback"),
    ])
    .create()
}

#[laravel::test(app = create_with_prefix)]
async fn the_prefix_moves_the_routes_and_the_login_page(app: Application) {
    let guest = app.get("/dashboard").await;
    guest.assert_redirect_to("/auth/login");
    app.get("/workos/login").await.assert_status(404);

    let login = app.get("/auth/login").with_cookies_from(&guest).await;
    let state = state_of(&login);
    app.get(format!("/auth/callback?code=user_01&state={state}"))
        .with_cookies_from(&login)
        .await
        .assert_status(302)
        .assert_authenticated();
}

fn create_without_routes() -> Application {
    builder(&[("WORKOS_ROUTES", "false")]).create()
}

#[laravel::test(app = create_without_routes)]
async fn workos_routes_false_boots_without_routes_or_login_page(app: Application) {
    app.get("/").await.assert_ok();
    app.get("/workos/login").await.assert_status(404);
    app.get("/workos/callback").await.assert_status(404);
    // No login page is marked, so `Authenticate` keeps its 401 instead of redirecting.
    app.get("/dashboard").await.assert_status(401);
}

/// The app's own login page.
async fn own_login() -> &'static str {
    "the app's own login page"
}

fn create_with_own_login_page() -> Application {
    builder(&[("WORKOS_MARK_LOGIN_PAGE", "false")])
        .with_routing(|routing, _| {
            routing.web(|r| {
                r.get("/login", own_login);
            });
        })
        .with_auth(|auth, _| {
            auth.__page(
                laravel::auth::__PageKind::Login,
                own_login,
                concat!(file!(), ":", line!()),
            );
        })
        .create()
}

/// A starter app: its own login page is marked before `with_workos` runs (as
/// `#[laravel::auth::page(login)]` is), and `WORKOS_MARK_LOGIN_PAGE` keeps its default.
fn create_with_starter_login_page() -> Application {
    let fake = FakeWorkos::new(CLIENT).user(profile("user_01", "taylor@example.com"));
    let builder = Application::configure()
        .replace_env(env(&[]))
        .with_auth(|auth, _| {
            auth.__page(
                laravel::auth::__PageKind::Login,
                own_login,
                concat!(file!(), ":", line!()),
            );
        })
        .with_workos::<MemoryStore>()
        .with_routing(|routing, _| {
            routing.web(|r| {
                r.get("/login", own_login);
                r.get("/dashboard", dashboard).middleware(Authenticate);
            });
        });
    TestWorkos::install(builder, &fake).create()
}

#[laravel::test(app = create_with_starter_login_page)]
async fn an_app_login_page_marked_first_wins_without_any_setting(app: Application) {
    app.get("/dashboard").await.assert_redirect_to("/login");
    let signed_in = testing::sign_in(&app, "user_01").await;
    app.get("/dashboard")
        .with_cookies_from(&signed_in)
        .await
        .assert_ok();
}

#[laravel::test(app = create_with_own_login_page)]
async fn mark_login_page_false_lets_the_app_mark_its_own(app: Application) {
    app.get("/dashboard").await.assert_redirect_to("/login");
    app.get("/login")
        .await
        .assert_see("the app's own login page");
    // Our routes still work; only the mark moved.
    app.get("/workos/login").await.assert_status(302);
}

/// Like ludus's `/workos/admin`: a page behind `Authenticate` that takes the member.
async fn admin(member: Member<WorkosUser>) -> String {
    format!("admin for {}", member.email)
}

/// Like ludus: the app's own login page at `/login` (behind `RedirectIfAuthenticated`, marked
/// before `with_workos` runs), and the app's own pages under our `/workos` prefix: one behind
/// `Authenticate`, one guarded only by the `Member` extractor.
fn create_like_ludus() -> Application {
    let fake = FakeWorkos::new(CLIENT).user(profile("user_01", "taylor@example.com"));
    let builder = Application::configure()
        .replace_env(env(&[]))
        .with_auth(|auth, _| {
            auth.__page(
                laravel::auth::__PageKind::Login,
                own_login,
                concat!(file!(), ":", line!()),
            );
        })
        .with_workos::<MemoryStore>()
        .with_routing(|routing, _| {
            routing.web(|r| {
                r.get("/", home);
                r.middleware(RedirectIfAuthenticated).group(|r| {
                    r.get("/login", own_login);
                });
                r.middleware(Authenticate).group(|r| {
                    r.get("/workos/admin", admin);
                });
                r.get("/workos/me", admin);
                r.fallback(not_found);
            });
        });
    TestWorkos::install(builder, &fake).create()
}

#[laravel::test(app = create_like_ludus)]
async fn a_guest_comes_back_to_an_app_page_under_our_prefix(app: Application) {
    // A guest on the app's `/workos/admin` goes to the app's own login page.
    let guest = app.get("/workos/admin").await;
    guest.assert_redirect_to("/login");
    // The login page records itself as the previous URL; the intended URL stays.
    let login_page = app.get("/login").with_cookies_from(&guest).await;
    login_page
        .assert_ok()
        .assert_see("the app's own login page");

    // "Sign in with WorkOS" → AuthKit → callback: back on the page the guest wanted.
    let callback = testing::sign_in(&app, "user_01").from(&login_page).await;
    let to = callback.header("location").expect("location");
    assert!(to.ends_with("/workos/admin"), "{to}");
    callback.assert_session_missing("url.intended");
    app.get("/workos/admin")
        .with_cookies_from(&callback)
        .await
        .assert_ok()
        .assert_see("admin for taylor@example.com");
}

#[laravel::test(app = create_like_ludus)]
async fn the_member_extractor_remembers_the_intended_page_like_authenticate(app: Application) {
    // No `Authenticate` on this route: the extractor's guest rejection is the framework's
    // `unauthenticated()`, so the login redirect remembers the page the same way.
    let guest = app.get("/workos/me").await;
    guest.assert_redirect_to("/login");
    guest.assert_session_where::<String>("url.intended", |url| url.ends_with("/workos/me"));

    let callback = testing::sign_in(&app, "user_01").from(&guest).await;
    let to = callback.header("location").expect("location");
    assert!(to.ends_with("/workos/me"), "{to}");
}
