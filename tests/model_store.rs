//! W5 `ModelStore<User>` in an app that already has password login: the app keeps its own session
//! guard (`auth.session::<model::Users<User>>()`, as the official starter kit registers it) and
//! adds only our provider. Sqlite in memory by default; the postgres and mysql rows set
//! `WORKOS_TEST_DATABASE_URL` or `DB_URL`.

#![cfg(all(
    feature = "store-model",
    feature = "testing",
    feature = "session-laravel"
))]

use std::panic::AssertUnwindSafe;

use laravel::Application;
use laravel::auth::{Auth, Authenticatable, Authenticate, RememberToken};
use laravel::foundation::ApplicationBuilder;
use laravel::hash::{Password, PasswordHash};
use laravel::http::Request;
use laravel::model::{self, create, model, update};
use laravel::testing::{MakesHttpRequests, TestRequest, TestResponse};
use laravel::time::Timestamp;
use laravel_workos::abilities::has_permission;
use laravel_workos::events::{SessionRefreshed, UserRegistered};
use laravel_workos::session::{SESSION_KEY, TokenSet};
use laravel_workos::store::{MemoryStore, ModelStore, Profile, UserStore, WorkosModel};
use laravel_workos::testing::{
    FakeWorkos, MemberBuilder, TestWorkos, TokenBuilder, profile, session_with_tokens, sign_in,
};
use laravel_workos::{Member, WithWorkos, WorkosServiceProvider};
use serde_json::Value;

/// The starter kit's `User`, plus the two WorkOS columns.
#[model]
#[derive(Authenticatable)]
pub struct User {
    pub id: i64,
    pub name: String,
    pub email: String,
    pub email_verified_at: Option<Timestamp>,
    #[serde(skip)]
    pub password: PasswordHash,
    #[serde(skip)]
    pub remember_token: Option<RememberToken>,
    pub workos_id: Option<String>,
    pub avatar: Option<String>,
    pub created_at: Timestamp,
    pub updated_at: Timestamp,
}

/// The README's example.
impl WorkosModel for User {
    fn workos_id(&self) -> Option<&str> {
        self.workos_id.as_deref()
    }

    async fn create_from_profile(profile: &Profile) -> laravel::Result<Self> {
        create!(User {
            name: profile.name().unwrap_or_default(),
            email: profile.email.clone(),
            email_verified_at: laravel::now(),
            workos_id: profile.workos_id.clone(),
            avatar: profile.avatar_url.clone().unwrap_or_default(),
            password: laravel::str::random(64),
        })
        .await
    }

    async fn update_from_profile(&mut self, profile: &Profile) -> laravel::Result<()> {
        update!(self {
            avatar: profile.avatar_url.clone().unwrap_or_default(),
        })
        .await
    }

    async fn find_existing(profile: &Profile) -> laravel::Result<Option<Self>> {
        if !profile.email_verified {
            return Ok(None);
        }
        User::first_where(User::email.eq(&profile.email)).await
    }

    async fn link(&mut self, profile: &Profile) -> laravel::Result<()> {
        update!(self {
            workos_id: profile.workos_id.clone(),
            avatar: profile.avatar_url.clone().unwrap_or_default(),
        })
        .await
    }
}

laravel::db::migrations!(fn users_table = "tests/fixtures/migrations/model_users");

const CLIENT: &str = "client_test";

fn database_url() -> String {
    ["WORKOS_TEST_DATABASE_URL", "DB_URL"]
        .into_iter()
        .find_map(|name| std::env::var(name).ok().filter(|url| !url.is_empty()))
        .unwrap_or_else(|| "sqlite::memory:".to_owned())
}

/// The app with WorkOS credentials.
fn starter_app() -> ApplicationBuilder {
    starter_app_without_credentials()
        .with_env("WORKOS_CLIENT_ID", CLIENT)
        .with_env("WORKOS_API_KEY", "sk_test_123")
        .with_env("WORKOS_REDIRECT_URL", "http://localhost/workos/callback")
}

/// The app before WorkOS: its own guard, a password login and a dashboard.
fn starter_app_without_credentials() -> ApplicationBuilder {
    Application::configure()
        .for_testing(env!("CARGO_MANIFEST_DIR"))
        .with_env(
            "APP_KEY",
            "base64:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
        )
        .with_env("DATABASE_URL", database_url())
        .with_migrations(users_table())
        .refresh_database()
        .with_auth(|auth, _| {
            auth.session::<model::Users<User>>();
        })
        .with_routing(|routing, _| {
            routing.web(|r| {
                r.post("/login", password_login);
                r.get("/dashboard", dashboard).middleware(Authenticate);
                r.get("/member", member).middleware(Authenticate);
                // The `Member<User>` extractor without `Authenticate`, so guests reach it.
                r.get("/member-only", member);
                r.get("/roles", roles).middleware(Authenticate);
                r.get("/projects", projects).middleware(Authenticate);
                r.post("/logout", logout);
            });
        })
}

/// The documented setup for an existing app: only our provider.
fn create() -> Application {
    let mut taylor = profile("user_taylor", "taylor@example.com");
    taylor.avatar_url = Some("https://example.com/taylor.jpg".to_owned());
    // Someone who added Taylor's email to their WorkOS account without verifying it.
    let mallory = profile("user_mallory", "taylor@example.com").unverified();
    let fake = FakeWorkos::new(CLIENT)
        .user(profile("user_new", "new@example.com"))
        .user(taylor)
        .user(mallory);
    let builder = starter_app().with_providers(|providers| {
        providers.add(WorkosServiceProvider::<ModelStore<User>>::new());
    });
    TestWorkos::install(builder, &fake).create()
}

/// The failures `create_reporting`'s app reported (and so logged at `error`).
static REPORTED: std::sync::Mutex<Vec<String>> = std::sync::Mutex::new(Vec::new());

/// `create`, recording every failure the framework reports. Only one test uses it, so
/// `REPORTED` sees no other test's failures.
fn create_reporting() -> Application {
    let fake = FakeWorkos::new(CLIENT);
    let builder = starter_app()
        .with_providers(|providers| {
            providers.add(WorkosServiceProvider::<ModelStore<User>>::new());
        })
        .with_errors(|errors, _| {
            errors.report_all(|error| {
                REPORTED
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .push(error.to_string());
            });
        });
    TestWorkos::install(builder, &fake).create()
}

fn reported() -> Vec<String> {
    REPORTED
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .clone()
}

/// The app's own password login (the credentials come in headers, to keep the fixture short).
async fn password_login(auth: Auth<User>, request: Request) -> laravel::Result<&'static str> {
    let email = request.header("x-email").unwrap_or_default().to_owned();
    let password = Password::from(request.header("x-password").unwrap_or_default());
    auth.attempt(&email, &password).await?;
    Ok("logged in")
}

/// `POST /login` with these credentials.
fn password_login_as(app: &Application, email: &str, password: &str) -> TestRequest {
    app.post("/login")
        .header("sec-fetch-site", "same-origin")
        .header("x-email", email)
        .header("x-password", password)
}

async fn dashboard(auth: Auth<User>) -> laravel::Result<String> {
    let user = auth.user().await?.expect("Authenticate let a user through");
    Ok(format!("dashboard for {} ({})", user.email, user.id))
}

async fn member(member: Member<User>) -> String {
    format!(
        "member {} {} org={:?}",
        member.email,
        member.claims().sub,
        member.organization()
    )
}

async fn roles(member: Member<User>) -> String {
    format!(
        "role={} roles={}",
        member.role().unwrap_or("-"),
        member.roles().join(",")
    )
}

/// A policy against `Member<User>`.
async fn projects(request: Request) -> laravel::Result<&'static str> {
    request
        .authorize::<Member<User>, _, _>(has_permission::<User>, "projects:read")
        .await?;
    Ok("projects")
}

async fn logout(auth: Auth<User>) -> laravel::Result<&'static str> {
    auth.logout().await?;
    Ok("bye")
}

async fn password_user(email: &str) -> User {
    create!(User {
        name: "Taylor",
        email: email.to_owned(),
        email_verified_at: laravel::now(),
        password: "secret",
    })
    .await
    .expect("a password user")
}

async fn reload(user: &User) -> User {
    User::find(user.id)
        .await
        .expect("query")
        .expect("the user exists")
}

/// A request from the browser of `session` whose session holds `tokens`.
fn with_tokens(request: TestRequest, session: &TestResponse, tokens: &TokenSet) -> TestRequest {
    request
        .with_cookies_from(session)
        .with_session(session_with_tokens(tokens))
}

#[laravel::test(app = create)]
async fn a_new_workos_user_is_created_and_signed_in_as_the_apps_user(app: Application) {
    let events = laravel::event::fake();

    let signed_in = sign_in(&app, "user_new").await;
    signed_in.assert_redirect();

    let user = User::first_where(User::workos_id.eq("user_new"))
        .await
        .unwrap()
        .expect("the callback created the user");
    assert_eq!(user.email, "new@example.com");
    assert_eq!(
        user.avatar.as_deref(),
        Some(""),
        "PHP stores '' without one"
    );
    assert!(user.email_verified_at.is_some(), "PHP sets it at creation");
    signed_in.assert_authenticated_as(&user);

    app.get("/dashboard")
        .with_cookies_from(&signed_in)
        .await
        .assert_ok()
        .assert_see(&format!("dashboard for new@example.com ({})", user.id));

    let registered = events.dispatched::<UserRegistered>();
    assert_eq!(registered.len(), 1);
    assert_eq!(registered[0].user_id, serde_json::json!(user.id));

    // A second sign-in finds the user by WorkOS ID: no second row, no second registration.
    sign_in(&app, "user_new")
        .await
        .assert_authenticated_as(&user);
    assert_eq!(User::query().count().await.unwrap(), 1);
    assert_eq!(events.dispatched::<UserRegistered>().len(), 1);
}

#[laravel::test(app = create)]
async fn a_password_user_is_linked_by_verified_email(app: Application) {
    let events = laravel::event::fake();
    let taylor = password_user("taylor@example.com").await;

    let signed_in = sign_in(&app, "user_taylor").await;

    signed_in.assert_authenticated_as(&taylor);
    let linked = reload(&taylor).await;
    assert_eq!(linked.workos_id.as_deref(), Some("user_taylor"));
    assert_eq!(
        linked.avatar.as_deref(),
        Some("https://example.com/taylor.jpg")
    );
    assert_eq!(User::query().count().await.unwrap(), 1);
    assert!(
        events.dispatched::<UserRegistered>().is_empty(),
        "linking isn't registering"
    );

    // The password still works after linking.
    password_login_as(&app, "taylor@example.com", "secret")
        .await
        .assert_ok()
        .assert_authenticated_as(&taylor);
}

#[laravel::test(app = create)]
async fn an_unverified_email_is_never_linked(app: Application) {
    let taylor = password_user("taylor@example.com").await;

    let events = laravel::event::fake();

    // `find_existing` refuses the unverified email, and creating a second user with the same
    // email breaks the unique index: the sign-in is refused instead of taking the account over.
    let signed_in = sign_in(&app, "user_mallory").await;

    signed_in.assert_forbidden();
    signed_in.assert_guest();
    assert_eq!(reload(&taylor).await.workos_id, None);
    assert_eq!(User::query().count().await.unwrap(), 1);
    assert!(events.dispatched::<UserRegistered>().is_empty());
    // The WorkOS session the code exchange created is ended, not left behind.
    assert_eq!(
        FakeWorkos::current()
            .await
            .count(http::Method::POST, "/user_management/sessions/revoke"),
        1
    );
}

#[laravel::test(app = create)]
async fn an_email_clash_is_a_typed_forbidden_error(_app: Application) {
    password_user("taylor@example.com").await;
    let mallory = profile("user_mallory", "taylor@example.com").unverified();

    let error = ModelStore::<User>::new()
        .sync(&mallory)
        .await
        .expect_err("the email is taken");

    assert_eq!(error.status(), 403);
    assert!(
        matches!(
            error.downcast_ref::<laravel_workos::error::Error>(),
            Some(laravel_workos::error::Error::UserConflict { workos_id }) if workos_id == "user_mallory"
        ),
        "{error:?}"
    );
}

#[laravel::test(app = create)]
async fn a_user_linked_to_another_workos_user_is_not_relinked(app: Application) {
    let mut taylor = password_user("taylor@example.com").await;
    update!(taylor {
        workos_id: "user_someone_else",
    })
    .await
    .unwrap();

    let signed_in = sign_in(&app, "user_taylor").await;

    signed_in.assert_server_error();
    signed_in.assert_guest();
    assert_eq!(
        reload(&taylor).await.workos_id.as_deref(),
        Some("user_someone_else")
    );
}

#[laravel::test(app = create)]
async fn password_login_works_alongside_workos(app: Application) {
    let taylor = password_user("taylor@example.com").await;

    let logged_in = password_login_as(&app, "taylor@example.com", "secret").await;
    logged_in.assert_ok().assert_authenticated_as(&taylor);

    // The session middleware lets a session without WorkOS tokens through.
    app.get("/dashboard")
        .with_cookies_from(&logged_in)
        .await
        .assert_ok()
        .assert_see("dashboard for taylor@example.com");

    // A password user is logged in but isn't a WorkOS member: the `Member<User>` extractor and a
    // policy on `Member<User>` both answer 403, JSON or not (not 401: they are authenticated).
    for path in ["/member", "/member-only", "/projects"] {
        app.get(path)
            .with_cookies_from(&logged_in)
            .await
            .assert_forbidden();
        app.get(path)
            .with_cookies_from(&logged_in)
            .header("accept", "application/json")
            .await
            .assert_forbidden();
    }

    // A wrong password still fails.
    password_login_as(&app, "taylor@example.com", "nope")
        .await
        .assert_guest();
}

#[laravel::test(app = create)]
async fn acting_as_a_password_user_is_not_a_member(app: Application) {
    let taylor = password_user("taylor@example.com").await;

    for path in ["/member", "/member-only", "/projects"] {
        app.get(path).acting_as(&taylor).await.assert_forbidden();
        app.get(path)
            .acting_as(&taylor)
            .header("accept", "application/json")
            .await
            .assert_forbidden();
    }
}

#[laravel::test(app = create_reporting)]
async fn the_member_extractor_refuses_a_password_user_without_an_error(app: Application) {
    let taylor = password_user("taylor@example.com").await;
    let logged_in = password_login_as(&app, "taylor@example.com", "secret").await;

    for path in ["/member", "/member-only"] {
        app.get(path)
            .with_cookies_from(&logged_in)
            .await
            .assert_forbidden();
        app.get(path).acting_as(&taylor).await.assert_forbidden();
    }
    app.get("/member-only").await.assert_unauthorized();
    assert_eq!(
        reported(),
        Vec::<String>::new(),
        "nothing reported or logged"
    );

    // `request.authorize::<Member<User>, ..>` asks the framework for `Auth<Member<User>>`, which
    // fails and is logged before our middleware turns it into a 403 (FW-14 upstream).
    app.get("/projects")
        .with_cookies_from(&logged_in)
        .await
        .assert_forbidden();
    let reported = reported();
    assert_eq!(reported.len(), 1, "{reported:?}");
    assert!(
        reported[0].contains("no session guard logs in"),
        "{reported:?}"
    );
}

#[laravel::test(app = create)]
async fn a_guest_is_unauthenticated_for_the_member_extractor(app: Application) {
    // This app marks no login page, so a guest gets 401 rather than a redirect.
    app.get("/member-only").await.assert_unauthorized();
    app.get("/member-only")
        .header("accept", "application/json")
        .await
        .assert_unauthorized();
}

#[laravel::test(app = create)]
async fn a_tokens_role_reaches_roles(app: Application) {
    let signed_in = sign_in(&app, "user_new").await;
    let fake = FakeWorkos::current().await;

    // Only `role`: the builder lists it in `roles` too, through the real middleware.
    let tokens = fake.issue(TokenBuilder::new("user_new").org("org_01").role("admin"));
    with_tokens(app.get("/roles"), &signed_in, &tokens)
        .await
        .assert_ok()
        .assert_see("role=admin roles=admin");

    // Only `roles`: `role` becomes the first.
    let tokens = fake.issue(
        TokenBuilder::new("user_new")
            .org("org_01")
            .roles(["billing", "support"]),
    );
    with_tokens(app.get("/roles"), &signed_in, &tokens)
        .await
        .assert_ok()
        .assert_see("role=billing roles=billing,support");

    // `MemberBuilder` keeps them consistent the same way.
    let user = User::first_where(User::workos_id.eq("user_new"))
        .await
        .unwrap()
        .expect("signed in");
    let member = MemberBuilder::new(user)
        .workos_id("user_new")
        .org("org_01")
        .role("admin")
        .build();
    app.get("/roles")
        .acting_as(&member)
        .await
        .assert_ok()
        .assert_see("role=admin roles=admin");
}

#[laravel::test(app = create)]
async fn the_member_reaches_handlers_and_policies(app: Application) {
    let signed_in = sign_in(&app, "user_new").await;
    let tokens = FakeWorkos::current().await.issue(
        TokenBuilder::new("user_new")
            .org("org_01")
            .permissions(["projects:read"]),
    );

    with_tokens(app.get("/member"), &signed_in, &tokens)
        .await
        .assert_ok()
        .assert_see("member new@example.com user_new org=Some(\"org_01\")");
    with_tokens(app.get("/projects"), &signed_in, &tokens)
        .await
        .assert_ok()
        .assert_see("projects");

    let without = FakeWorkos::current()
        .await
        .issue(TokenBuilder::new("user_new").org("org_01"));
    with_tokens(app.get("/projects"), &signed_in, &without)
        .await
        .assert_forbidden();
}

#[laravel::test(app = create)]
async fn an_expired_token_is_refreshed_for_the_apps_user(app: Application) {
    let events = laravel::event::fake();
    let signed_in = sign_in(&app, "user_new").await;
    let expired = FakeWorkos::current()
        .await
        .issue(TokenBuilder::new("user_new").org("org_01").expired());

    let response = with_tokens(app.get("/member"), &signed_in, &expired).await;

    response
        .assert_ok()
        .assert_see("member new@example.com user_new");
    let old = expired.refresh_token.expose().to_owned();
    response.assert_session_where::<Value>(SESSION_KEY, |stored| {
        stored["refresh_token"]
            .as_str()
            .is_some_and(|new| new != old)
    });
    assert_eq!(events.dispatched::<SessionRefreshed>().len(), 1);
}

#[laravel::test(app = create)]
async fn workos_logout_logs_out_of_the_apps_guard(app: Application) {
    let signed_in = sign_in(&app, "user_new").await;

    let logout = app
        .post("/workos/logout")
        .header("sec-fetch-site", "same-origin")
        .with_cookies_from(&signed_in)
        .await;

    logout.assert_guest();
    // This app marks no login page, so `Authenticate` answers 401 instead of redirecting.
    app.get("/dashboard")
        .with_cookies_from(&logout)
        .await
        .assert_unauthorized();
}

/// The panic message of `f`.
fn panic_message(f: impl FnOnce()) -> String {
    let error = std::panic::catch_unwind(AssertUnwindSafe(f)).expect_err("a panic");
    error
        .downcast_ref::<String>()
        .cloned()
        .or_else(|| error.downcast_ref::<&str>().map(|s| (*s).to_owned()))
        .unwrap_or_default()
}

#[test]
fn with_workos_in_an_app_with_a_guard_panics_with_the_fix() {
    let message = panic_message(|| {
        drop(starter_app().with_workos::<ModelStore<User>>().create());
    });

    assert!(
        message.contains("the app already has a session guard"),
        "{message}"
    );
    assert!(
        message.contains("WorkosServiceProvider::<laravel_workos::store::ModelStore<User>>"),
        "{message}"
    );
    assert!(
        message.contains("tests/model_store.rs"),
        "points at the app's call: {message}"
    );
}

#[laravel::test]
async fn the_provider_fails_at_boot_without_a_guard_for_the_stores_user() {
    // The ludus mistake: the app's guard logs in `User`, the store's user is `WorkosUser`.
    let app = starter_app()
        .with_providers(|providers| {
            providers.add(WorkosServiceProvider::<MemoryStore>::new());
        })
        .create();

    let error = app.boot().await.expect_err("boot fails").to_string();

    assert!(
        error.contains("no session guard logs in `laravel_workos::store::WorkosUser`"),
        "{error}"
    );
    assert!(error.contains("ModelStore<User>"), "{error}");
}

/// A new app: `with_workos::<ModelStore<User>>()` registers the guard over our `Users<ModelStore<User>>`
/// provider, so `ModelStore::find` loads the session's user.
fn create_new_app() -> Application {
    let fake = FakeWorkos::new(CLIENT).user(profile("user_new", "new@example.com"));
    let builder = Application::configure()
        .for_testing(env!("CARGO_MANIFEST_DIR"))
        .with_env(
            "APP_KEY",
            "base64:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
        )
        .with_env("WORKOS_CLIENT_ID", CLIENT)
        .with_env("WORKOS_API_KEY", "sk_test_123")
        .with_env("WORKOS_REDIRECT_URL", "http://localhost/workos/callback")
        .with_env("DATABASE_URL", database_url())
        .with_migrations(users_table())
        .refresh_database()
        .with_workos::<ModelStore<User>>()
        .with_routing(|routing, _| {
            routing.web(|r| {
                r.get("/dashboard", dashboard).middleware(Authenticate);
                r.get("/member", member).middleware(Authenticate);
            });
        });
    TestWorkos::install(builder, &fake).create()
}

#[laravel::test(app = create_new_app)]
async fn with_workos_works_in_a_new_app(app: Application) {
    app.get("/dashboard")
        .await
        .assert_redirect_to("/workos/login");

    let signed_in = sign_in(&app, "user_new").await;
    let user = User::first_where(User::workos_id.eq("user_new"))
        .await
        .unwrap()
        .expect("created");
    signed_in.assert_authenticated_as(&user);

    // Our provider's `find` (`ModelStore::find`) loads the user from the session.
    app.get("/dashboard")
        .with_cookies_from(&signed_in)
        .await
        .assert_ok()
        .assert_see(&format!("dashboard for new@example.com ({})", user.id));
    app.get("/member")
        .with_cookies_from(&signed_in)
        .await
        .assert_ok()
        .assert_see("member new@example.com user_new");
}

/// The app's existing test suite, with our provider added but no `WORKOS_*` set.
fn create_without_credentials() -> Application {
    starter_app_without_credentials()
        .with_providers(|providers| {
            providers.add(WorkosServiceProvider::<ModelStore<User>>::new());
        })
        .create()
}

#[laravel::test(app = create_without_credentials)]
async fn the_apps_own_tests_run_without_workos_credentials(app: Application) {
    let taylor = password_user("taylor@example.com").await;

    app.get("/dashboard").await.assert_unauthorized();
    let logged_in = password_login_as(&app, "taylor@example.com", "secret").await;
    logged_in.assert_ok().assert_authenticated_as(&taylor);
    app.get("/dashboard")
        .with_cookies_from(&logged_in)
        .await
        .assert_ok();
    app.get("/dashboard").acting_as(&taylor).await.assert_ok();
}
