//! C2: password sign-in (`POST {prefix}/login`), Breeze's throttle, `Redirect::intended`, the
//! continuation → pending step, an organization's answers (selection, `sso_required`, auth
//! methods), `DELETE {prefix}/pending`, and the library calls (`signin::password`, and C3's and
//! C7's `verify_email`, `send_magic_code`, `magic_code`, `select_organization`) from an app's own
//! handlers. Every answer is checked for the three kinds of request: a plain form, an Inertia
//! visit, and JSON.
#![cfg(all(feature = "testing", feature = "signin"))]

use http::Method;
use laravel::Application;
use laravel::auth::Authenticate;
use laravel::config::Env;
use laravel::foundation::ApplicationBuilder;
use laravel::http::{Request, Response};
use laravel::testing::{MakesHttpRequests, TestRequest, TestResponse};
use std::collections::HashMap;

use laravel_workos::events::SignedIn;
use laravel_workos::session::{LOGIN_STATE_KEY, SESSION_KEY, TokenSet};
use laravel_workos::signin::{self, Outcome, PENDING_KEY, SignInError, Step};
use laravel_workos::store::{MemoryStore, WorkosUser};
use laravel_workos::testing::{
    Continue, FakeWorkos, PendingBuilder, TestWorkos, profile, sign_in_with_password,
};
use laravel_workos::{Member, WithWorkos};
use serde_json::{Value, json};

const CLIENT: &str = "client_test";
const AUTHORIZE: &str = "https://api.workos.com/user_management/authorize";
const AUTHENTICATE: &str = "/user_management/authenticate";
const FAILED: &str = "These credentials do not match our records.";

fn env(vars: &[(&str, &str)]) -> Env {
    let mut env = Env::default();
    env.set(
        [
            (
                "APP_KEY",
                "base64:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
            ),
            ("WORKOS_CLIENT_ID", CLIENT),
            ("WORKOS_API_KEY", "sk_test_123"),
            ("WORKOS_REDIRECT_URL", "http://localhost/workos/callback"),
        ]
        .iter()
        .chain(vars)
        .map(|(key, value)| ((*key).to_owned(), (*value).to_owned()))
        .collect(),
    );
    env
}

async fn page() -> &'static str {
    "page"
}

/// An app's own invite handler that signs in with `signin::password` and lands back on its page.
async fn accept_invite(request: Request) -> laravel::Result<Response> {
    let outcome = signin::password(request, "ada@example.net", "secret")
        .return_to("/invites/1")
        .await?;
    Ok(outcome.into_response())
}

/// The same, with a `return_to` on another origin: the app's bug.
async fn accept_invite_elsewhere(request: Request) -> laravel::Result<Response> {
    let outcome = signin::password(request, "ada@example.net", "secret")
        .return_to("https://evil.test/")
        .await?;
    Ok(outcome.into_response())
}

/// An app handler that inspects the outcome.
async fn sign_in_and_describe(request: Request) -> laravel::Result<String> {
    Ok(
        match signin::password(request, "eve@example.net", "secret").await? {
            Outcome::SignedIn(done) => format!("signed in, to {}", done.redirect()),
            Outcome::Pending(next) => format!("pending {} at {}", next.step(), next.page()),
            _ => "other".to_owned(),
        },
    )
}

/// An app's own code page, on `signin::verify_email`: the fake's default code, or a wrong one.
async fn my_verify(request: Request) -> laravel::Result<Response> {
    Ok(signin::verify_email(request, "123456")
        .await?
        .into_response())
}

async fn my_wrong_verify(request: Request) -> laravel::Result<String> {
    match signin::verify_email(request, "000000").await {
        Ok(_) => Ok("signed in".to_owned()),
        Err(error) => Ok(format!("{error}; start again: {}", error.ends_pending())),
    }
}

/// An app's own magic-code pages, on `signin::send_magic_code` and `signin::magic_code`.
async fn my_send_magic(request: Request) -> laravel::Result<Response> {
    Ok(signin::send_magic_code(request, "Ada@Example.net")
        .return_to("/welcome")
        .await?
        .into_response())
}

async fn my_magic(request: Request) -> laravel::Result<Response> {
    Ok(signin::magic_code(request, "123456").await?.into_response())
}

/// An app's own organization picker, on `signin::select_organization`, with an ID the sign-in
/// didn't offer.
async fn my_bad_organization(request: Request) -> laravel::Result<String> {
    match signin::select_organization(request, "org_elsewhere").await {
        Err(SignInError::InvalidOrganization) => Ok("not offered".to_owned()),
        other => Ok(format!("{other:?}")),
    }
}

async fn whoami(member: Member<WorkosUser>) -> String {
    format!(
        "{} {}",
        member.email,
        member.organization().unwrap_or("no organization")
    )
}

fn fake() -> FakeWorkos {
    FakeWorkos::new(CLIENT)
        .user_with_password(profile("user_ada", "ada@example.net"), "secret")
        .user_with_password(
            profile("user_eve", "eve@example.net").unverified(),
            "secret",
        )
        .user(profile("user_nopass", "nopass@example.net"))
        .user_with_password(profile("user_multi", "multi@example.net"), "secret")
        .organizations("user_multi", [("org_a", "Acme"), ("org_b", "Beta")])
        .user_with_password(profile("user_one", "one@example.net"), "secret")
        .organizations("user_one", [("org_only", "Only")])
}

fn builder(vars: &[(&str, &str)]) -> ApplicationBuilder {
    let builder = Application::configure()
        .replace_env(env(vars))
        .with_workos::<MemoryStore>()
        .with_routing(|routing, _| {
            routing.web(|r| {
                r.get("/", page);
                r.get("/login", page);
                r.get("/dashboard", page).middleware(Authenticate);
                r.post("/invites/1/accept", accept_invite);
                r.post("/invites/2/accept", accept_invite_elsewhere);
                r.post("/describe", sign_in_and_describe);
                r.post("/my/verify", my_verify);
                r.post("/my/wrong-verify", my_wrong_verify);
                r.post("/my/magic/send", my_send_magic);
                r.post("/my/magic", my_magic);
                r.post("/my/organization", my_bad_organization);
                r.get("/whoami", whoami);
            });
        });
    TestWorkos::install(builder, &fake())
}

fn create() -> Application {
    builder(&[]).create()
}

fn create_with_home() -> Application {
    builder(&[("WORKOS_HOME", "/dashboard")]).create()
}

fn create_with_verify_page() -> Application {
    builder(&[("WORKOS_SIGNIN_VERIFY_EMAIL_PAGE", "/verify")]).create()
}

fn create_with_login_page() -> Application {
    builder(&[("WORKOS_SIGNIN_LOGIN_PAGE", "/entrar")]).create()
}

fn create_without_password() -> Application {
    builder(&[("WORKOS_SIGNIN_PASSWORD", "false")]).create()
}

fn create_without_signin_routes() -> Application {
    builder(&[("WORKOS_SIGNIN_ROUTES", "false")]).create()
}

fn create_with_signin_prefix() -> Application {
    builder(&[("WORKOS_SIGNIN_PREFIX", "/auth")]).create()
}

/// A same-origin form post from the login page.
fn post(app: &Application, uri: &str) -> TestRequest {
    app.post(uri)
        .header("sec-fetch-site", "same-origin")
        .header("referer", "http://localhost/login")
}

fn login(app: &Application, email: &str, password: &str) -> TestRequest {
    post(app, "/workos/login").form([("email", email), ("password", password)])
}

fn login_json(app: &Application, email: &str, password: &str) -> TestRequest {
    post(app, "/workos/login").json(json!({ "email": email, "password": password }))
}

/// The flashed validation errors of a redirect back.
fn flashed_errors(response: &TestResponse) -> Value {
    response
        .session("errors")
        .cloned()
        .unwrap_or_else(|| panic!("no flashed errors: {:?}", response.session("errors")))
}

fn password_grants(fake: &FakeWorkos) -> Vec<Value> {
    fake.requests()
        .into_iter()
        .filter(|r| r.method == Method::POST && r.path == AUTHENTICATE)
        .filter_map(|r| r.body)
        .filter(|body| body["grant_type"] == "password")
        .collect()
}

// --- Success ------------------------------------------------------------------------------------

#[laravel::test(app = create)]
async fn a_form_signs_in_and_lands_on_workos_home(app: Application) {
    let events = laravel::event::fake();
    let fake = FakeWorkos::current().await;

    let response = login(&app, "ada@example.net", "secret")
        .header("user-agent", "TestBrowser/1.0")
        .await;

    response.assert_redirect_to("/");
    response.assert_authenticated();
    response.assert_session_where::<TokenSet>(SESSION_KEY, |tokens| {
        tokens.refresh_token.expose().starts_with("refresh_fake_")
    });
    let signed_in = events.dispatched::<SignedIn>();
    assert_eq!(signed_in.len(), 1);
    assert_eq!(signed_in[0].workos_id, "user_ada");

    // The grant carried the credentials and Radar's fields.
    let grants = password_grants(&fake);
    assert_eq!(grants.len(), 1);
    assert_eq!(grants[0]["email"], "ada@example.net");
    assert_eq!(grants[0]["password"], "secret");
    assert_eq!(grants[0]["user_agent"], "TestBrowser/1.0");
    assert!(grants[0]["ip_address"].is_string());
    assert_eq!(grants[0]["client_secret"], "sk_test_123");

    // Signed in for the next request.
    app.get("/dashboard")
        .with_cookies_from(&response)
        .await
        .assert_ok();
}

#[laravel::test(app = create)]
async fn the_email_is_lowercased(app: Application) {
    login(&app, "  Ada@Example.NET", "secret")
        .await
        .assert_redirect_to("/")
        .assert_authenticated();
}

#[laravel::test(app = create)]
async fn a_guest_comes_back_to_the_intended_page(app: Application) {
    let guest = app.get("/dashboard").await;
    guest.assert_redirect();

    let response = sign_in_with_password(&app, "ada@example.net", "secret")
        .from(&guest)
        .await;
    response.assert_redirect_to("http://localhost/dashboard");
    // `Redirect::intended` uses it once.
    response.assert_session_missing("url.intended");
}

#[laravel::test(app = create)]
async fn an_inertia_visit_is_redirected_too(app: Application) {
    let guest = app.get("/dashboard").await;
    login(&app, "ada@example.net", "secret")
        .header("x-inertia", "true")
        .with_cookies_from(&guest)
        .await
        .assert_status(302)
        .assert_redirect_to("http://localhost/dashboard");
}

#[laravel::test(app = create)]
async fn json_gets_where_to_go(app: Application) {
    login_json(&app, "ada@example.net", "secret")
        .await
        .assert_ok()
        .assert_exact_json(json!({ "next": null, "redirect": "/" }));
}

#[laravel::test(app = create_with_home)]
async fn without_an_intended_page_it_lands_on_workos_home(app: Application) {
    sign_in_with_password(&app, "ada@example.net", "secret")
        .await
        .assert_redirect_to("/dashboard");
}

#[laravel::test(app = create)]
async fn a_signed_in_user_is_sent_home(app: Application) {
    let signed_in = sign_in_with_password(&app, "ada@example.net", "secret").await;
    let fake = FakeWorkos::current().await;
    login(&app, "ada@example.net", "secret")
        .with_cookies_from(&signed_in)
        .await
        .assert_redirect_to("http://localhost");
    assert_eq!(password_grants(&fake).len(), 1, "no second grant");
}

// --- Wrong credentials ---------------------------------------------------------------------------

#[laravel::test(app = create)]
async fn a_wrong_password_and_an_unknown_email_read_the_same(app: Application) {
    let wrong = login(&app, "ada@example.net", "nope").await;
    wrong.assert_redirect_to("http://localhost/login");
    wrong.assert_guest();
    let unknown = login(&app, "nobody@example.net", "secret").await;
    let no_password = login(&app, "nopass@example.net", "secret").await;
    let expected = json!({ "email": [FAILED] });
    for response in [&wrong, &unknown, &no_password] {
        response.assert_redirect_back_with_errors(&["email"]);
        assert_eq!(flashed_errors(response)["default"], expected);
    }
    // The old input comes back, without the password.
    wrong.assert_session_has_input("email", "ada@example.net");
    wrong.assert_session_missing_input("password");

    for email in ["ada@example.net", "nobody@example.net"] {
        login_json(&app, email, "nope")
            .await
            .assert_status(422)
            .assert_exact_json(json!({ "message": FAILED, "errors": { "email": [FAILED] } }));
    }
}

#[laravel::test(app = create)]
async fn an_inertia_visit_gets_its_errors_back(app: Application) {
    let response = login(&app, "ada@example.net", "nope")
        .header("x-inertia", "true")
        .await;
    response.assert_redirect_back_with_errors(&["email"]);
    assert_eq!(
        flashed_errors(&response)["default"],
        json!({ "email": [FAILED] })
    );
}

#[laravel::test(app = create)]
async fn the_form_is_validated_before_workos_is_called(app: Application) {
    let fake = FakeWorkos::current().await;
    post(&app, "/workos/login")
        .form([("email", "not-an-email")])
        .await
        .assert_redirect_back_with_errors(&["email", "password"]);
    post(&app, "/workos/login")
        .json(json!({ "email": "ada@example.net" }))
        .await
        .assert_status(422)
        .assert_invalid(&["password"]);
    assert!(password_grants(&fake).is_empty());
}

// --- Throttle ------------------------------------------------------------------------------------

#[laravel::test(app = create)]
async fn the_sixth_failed_attempt_a_minute_is_throttled(app: Application) {
    let fake = FakeWorkos::current().await;
    for _ in 0..5 {
        login_json(&app, "ada@example.net", "nope")
            .await
            .assert_status(422)
            .assert_json_path("errors.email.0", FAILED);
    }
    // The sixth doesn't reach WorkOS, even with the right password.
    let throttled = login_json(&app, "ada@example.net", "secret").await;
    throttled.assert_status(422);
    let message = throttled.json()["errors"]["email"][0]
        .as_str()
        .unwrap()
        .to_owned();
    assert!(
        message.starts_with("Too many login attempts. Please try again in ")
            && message.ends_with(" seconds."),
        "{message}"
    );
    assert_eq!(password_grants(&fake).len(), 5);

    // The count is per email and IP (Breeze's `email|ip`).
    login_json(&app, "ada@example.net", "secret")
        .with_ip([10, 0, 0, 2])
        .await
        .assert_ok();
    login_json(&app, "eve@example.net", "nope")
        .await
        .assert_status(422)
        .assert_json_path("errors.email.0", FAILED);

    // Case and spaces around the email don't give fresh attempts.
    for variant in [" ada@example.net ", "ADA@example.net"] {
        login_json(&app, variant, "secret")
            .await
            .assert_status(422)
            .assert_json_path("errors.email.0", message.as_str());
    }
    // Five failures, then one from another IP and one for Eve: the variants never got through.
    assert_eq!(password_grants(&fake).len(), 7);

    // A form gets the same message as a field error.
    let form = login(&app, "ada@example.net", "secret").await;
    form.assert_redirect_back_with_errors(&["email"]);
    assert_eq!(
        flashed_errors(&form)["default"]["email"][0],
        message.as_str()
    );
}

#[laravel::test(app = create)]
async fn a_sign_in_clears_the_count(app: Application) {
    let fake = FakeWorkos::current().await;
    for _ in 0..4 {
        login_json(&app, "ada@example.net", "nope")
            .await
            .assert_status(422);
    }
    login_json(&app, "ada@example.net", "secret")
        .await
        .assert_ok();
    for _ in 0..5 {
        login_json(&app, "ada@example.net", "nope")
            .await
            .assert_json_path("errors.email.0", FAILED);
    }
    assert_eq!(password_grants(&fake).len(), 10);
}

#[laravel::test(app = create)]
async fn workos_throttling_is_the_throttle_message(app: Application) {
    FakeWorkos::current().await.reply_once(
        Method::POST,
        AUTHENTICATE,
        429,
        json!({ "code": "rate_limit_exceeded", "message": "Rate limit exceeded." }),
    );
    // Without a `Retry-After`, a minute.
    login_json(&app, "ada@example.net", "secret")
        .await
        .assert_status(422)
        .assert_json_path(
            "errors.email.0",
            "Too many login attempts. Please try again in 60 seconds.",
        );
}

#[laravel::test(app = create)]
async fn a_workos_outage_is_a_server_error(app: Application) {
    FakeWorkos::current().await.reply_once(
        Method::POST,
        AUTHENTICATE,
        500,
        json!({ "message": "Internal Server Error" }),
    );
    login_json(&app, "ada@example.net", "secret")
        .await
        .assert_status(502);
}

// --- A next step ---------------------------------------------------------------------------------

#[laravel::test(app = create)]
async fn an_unverified_email_goes_to_the_verify_step(app: Application) {
    let events = laravel::event::fake();
    let response = login(&app, "eve@example.net", "secret").await;

    response.assert_redirect_to("/login");
    response.assert_guest();
    response.assert_session_where::<Value>(PENDING_KEY, |pending| {
        pending["step"] == "verify-email"
            && pending["email"] == "eve@example.net"
            && pending["token"]
                .as_str()
                .is_some_and(|t| t.starts_with("pending_fake_"))
            && pending["email_verification_id"]
                .as_str()
                .is_some_and(|id| id.starts_with("email_verification_fake_"))
    });
    assert!(events.dispatched::<SignedIn>().is_empty());

    // Inertia is sent to the step's page the same way.
    login(&app, "eve@example.net", "secret")
        .header("x-inertia", "true")
        .await
        .assert_status(302)
        .assert_redirect_to("/login");
}

#[laravel::test(app = create_with_verify_page)]
async fn a_step_goes_to_its_own_page(app: Application) {
    login(&app, "eve@example.net", "secret")
        .await
        .assert_redirect_to("/verify");
}

#[laravel::test(app = create)]
async fn json_gets_the_next_step_and_its_props(app: Application) {
    let response = login_json(&app, "eve@example.net", "secret").await;
    response.assert_ok();
    let body = response.json();
    assert_eq!(body["next"], "verify-email");
    assert_eq!(body["step"], "verify-email");
    assert_eq!(body["email"], "eve@example.net");
    assert!(body["expires_at"].is_u64());
    assert_eq!(body["methods"]["password"], true);
    assert!(
        !response.text().contains("pending_fake_"),
        "the pending token never reaches the client"
    );
}

#[laravel::test(app = create)]
async fn a_two_factor_continuation_carries_its_factors(app: Application) {
    FakeWorkos::current().await.reply_once(
        Method::POST,
        AUTHENTICATE,
        403,
        json!({
            "code": "mfa_challenge",
            "message": "The user must complete an MFA challenge to finish authenticating.",
            "pending_authentication_token": "pending_mfa",
            "authentication_factors": [{ "id": "auth_factor_1", "type": "totp" }],
            "user": { "object": "user", "id": "user_ada", "email": "ada@example.net" },
        }),
    );
    login_json(&app, "ada@example.net", "secret")
        .await
        .assert_ok()
        .assert_json_path("next", "two-factor")
        .assert_json_path(
            "factors",
            json!([{ "id": "auth_factor_1", "type": "totp" }]),
        );
}

#[laravel::test(app = create)]
async fn a_right_password_with_a_step_clears_the_count(app: Application) {
    let fake = FakeWorkos::current().await;
    for _ in 0..4 {
        login_json(&app, "eve@example.net", "nope")
            .await
            .assert_status(422);
    }
    login_json(&app, "eve@example.net", "secret")
        .await
        .assert_json_path("next", "verify-email");
    for _ in 0..5 {
        login_json(&app, "eve@example.net", "nope")
            .await
            .assert_json_path("errors.email.0", FAILED);
    }
    assert_eq!(password_grants(&fake).len(), 10);
}

#[laravel::test(app = create)]
async fn a_new_attempt_forgets_the_pending_sign_in(app: Application) {
    let session = PendingBuilder::new(Step::TwoFactor, "eve@example.net").session();
    login(&app, "ada@example.net", "nope")
        .with_session(session.clone())
        .await
        .assert_session_missing(PENDING_KEY);
    login(&app, "ada@example.net", "secret")
        .with_session(session)
        .await
        .assert_authenticated()
        .assert_session_missing(PENDING_KEY);
}

// --- DELETE /pending -----------------------------------------------------------------------------

#[laravel::test(app = create)]
async fn use_another_account_forgets_the_pending_sign_in(app: Application) {
    let session = PendingBuilder::new(Step::VerifyEmail, "eve@example.net").session();
    let response = app
        .delete("/workos/pending")
        .header("sec-fetch-site", "same-origin")
        .with_session(session.clone())
        .await;
    response.assert_status(303).assert_redirect_to("/login");
    response.assert_session_missing(PENDING_KEY);

    // Inertia gets the same 303; JSON a 204.
    app.delete("/workos/pending")
        .header("sec-fetch-site", "same-origin")
        .header("x-inertia", "true")
        .with_session(session.clone())
        .await
        .assert_status(303);
    app.delete("/workos/pending")
        .header("sec-fetch-site", "same-origin")
        .header("accept", "application/json")
        .with_session(session)
        .await
        .assert_status(204)
        .assert_session_missing(PENDING_KEY);

    // Nothing pending is fine too.
    app.delete("/workos/pending")
        .header("sec-fetch-site", "same-origin")
        .await
        .assert_redirect_to("/login");
}

#[laravel::test(app = create_with_login_page)]
async fn use_another_account_goes_to_the_configured_login_page(app: Application) {
    app.delete("/workos/pending")
        .header("sec-fetch-site", "same-origin")
        .await
        .assert_redirect_to("/entrar");
}

// --- Switches and prefix -------------------------------------------------------------------------

#[laravel::test(app = create_without_password)]
async fn password_sign_in_can_be_turned_off(app: Application) {
    let response = login(&app, "ada@example.net", "secret").await;
    assert!(
        matches!(response.status().as_u16(), 404 | 405),
        "{}",
        response.status()
    );
    // "Use another account" stays.
    app.delete("/workos/pending")
        .header("sec-fetch-site", "same-origin")
        .await
        .assert_status(303);
}

#[laravel::test(app = create_without_signin_routes)]
async fn the_sign_in_routes_can_be_turned_off(app: Application) {
    let response = login(&app, "ada@example.net", "secret").await;
    assert!(matches!(response.status().as_u16(), 404 | 405));
    let response = app
        .delete("/workos/pending")
        .header("sec-fetch-site", "same-origin")
        .await;
    assert!(matches!(response.status().as_u16(), 404 | 405));
    // The hosted routes stay.
    app.get("/workos/login").await.assert_status(302);
}

#[laravel::test(app = create_with_signin_prefix)]
async fn the_sign_in_routes_follow_their_prefix(app: Application) {
    sign_in_with_password(&app, "ada@example.net", "secret")
        .await
        .assert_redirect_to("/")
        .assert_authenticated();
    app.get("/workos/login").await.assert_status(302);
}

// --- The library call ----------------------------------------------------------------------------

#[laravel::test(app = create)]
async fn an_apps_handler_signs_in_and_returns_to_its_page(app: Application) {
    // `return_to` wins over the intended page.
    let guest = app.get("/dashboard").await;
    post(&app, "/invites/1/accept")
        .with_cookies_from(&guest)
        .await
        .assert_redirect_to("/invites/1")
        .assert_authenticated()
        .assert_session_present("url.intended");
}

#[laravel::test(app = create)]
async fn a_return_to_on_another_origin_is_refused(app: Application) {
    let fake = FakeWorkos::current().await;
    post(&app, "/invites/2/accept")
        .await
        .assert_status(500)
        .assert_guest();
    assert!(password_grants(&fake).is_empty());
}

#[laravel::test(app = create)]
async fn an_apps_handler_sees_the_pending_step(app: Application) {
    let response = post(&app, "/describe").await;
    response
        .assert_ok()
        .assert_see("pending verify-email at /login");
    response.assert_session_present(PENDING_KEY);
}

#[laravel::test(app = create)]
async fn a_pending_step_keeps_the_return_to(app: Application) {
    // Eve's sign-in needs a step: the page it lands on afterwards is kept for the step's route.
    let outcome = post(&app, "/invites/1/accept").await;
    outcome.assert_redirect_to("/invites/1");
    let fake = FakeWorkos::current().await;
    fake.reply_once(
        Method::POST,
        AUTHENTICATE,
        403,
        json!({
            "code": "email_verification_required",
            "email": "ada@example.net",
            "pending_authentication_token": "pending_x",
            "email_verification_id": "email_verification_1",
        }),
    );
    post(&app, "/invites/1/accept")
        .await
        .assert_redirect_to("/login")
        .assert_session_where::<Value>(PENDING_KEY, |pending| pending["return_to"] == "/invites/1");
}

// --- Across units --------------------------------------------------------------------------------

/// Password, then the code WorkOS emailed (C3's step), then signed in on the intended page.
#[laravel::test(app = create)]
async fn an_unverified_user_signs_in_with_the_emailed_code(app: Application) {
    let guest = app.get("/dashboard").await;
    let step = login(&app, "eve@example.net", "secret")
        .with_cookies_from(&guest)
        .await;
    step.assert_redirect_to("/login");
    let code = FakeWorkos::current()
        .await
        .last_verification_code("eve@example.net")
        .expect("WorkOS emailed a code");
    let done = post(&app, "/workos/email/verify")
        .with_cookies_from(&step)
        .form([("code", code.as_str())])
        .await;
    done.assert_redirect_to("http://localhost/dashboard")
        .assert_authenticated()
        .assert_session_missing(PENDING_KEY);
}

#[laravel::test(app = create)]
async fn an_apps_handler_finishes_the_verify_step(app: Application) {
    let step = login(&app, "eve@example.net", "secret").await;
    post(&app, "/my/verify")
        .with_cookies_from(&step)
        .await
        .assert_redirect_to("/")
        .assert_authenticated();
}

#[laravel::test(app = create)]
async fn the_third_wrong_code_ends_the_sign_in_for_an_apps_handler(app: Application) {
    let mut cookies = login(&app, "eve@example.net", "secret").await;
    for expected in [
        "the code is invalid or has expired; start again: false",
        "the code is invalid or has expired; start again: false",
        "too many wrong codes; start again: true",
    ] {
        let response = post(&app, "/my/wrong-verify")
            .with_cookies_from(&cookies)
            .await;
        response.assert_ok().assert_see(expected);
        cookies = response;
    }
    cookies.assert_session_missing(PENDING_KEY);
    post(&app, "/my/wrong-verify")
        .with_cookies_from(&cookies)
        .await
        .assert_see("the pending sign-in expired; start again: true");
}

#[laravel::test(app = create)]
async fn an_apps_handler_signs_in_with_a_magic_code(app: Application) {
    let sent = post(&app, "/my/magic/send").await;
    sent.assert_redirect_to("/login")
        .assert_session_has("status", "We sent a code to your email.");
    sent.assert_session_where::<Value>(PENDING_KEY, |pending| {
        pending["step"] == "magic-code"
            && pending["email"] == "ada@example.net"
            && pending["return_to"] == "/welcome"
    });
    post(&app, "/my/magic")
        .with_cookies_from(&sent)
        .await
        .assert_redirect_to("/welcome")
        .assert_authenticated();
}

// --- An organization's answers -----------------------------------------------------------------

/// The query of a redirect to WorkOS's authorization endpoint.
#[track_caller]
fn authorize_query(location: &str) -> HashMap<String, String> {
    assert!(location.starts_with(AUTHORIZE), "{location}");
    url::Url::parse(location)
        .expect("an absolute URL")
        .query_pairs()
        .into_owned()
        .collect()
}

#[laravel::test(app = create)]
async fn a_member_of_several_organizations_picks_one_after_the_password(app: Application) {
    let step = login(&app, "multi@example.net", "secret").await;
    step.assert_redirect_to("/login").assert_guest();
    step.assert_session_where::<Value>(PENDING_KEY, |pending| {
        pending["step"] == "organization" && pending["email"] == "multi@example.net"
    });

    let done = post(&app, "/workos/organization")
        .form([("organization_id", "org_b")])
        .with_cookies_from(&step)
        .await;
    done.assert_redirect_to("/")
        .assert_authenticated()
        .assert_session_missing(PENDING_KEY);
    app.get("/whoami")
        .with_cookies_from(&done)
        .await
        .assert_see("multi@example.net org_b");
}

#[laravel::test(app = create)]
async fn a_member_of_one_organization_signs_in_to_it_with_the_password(app: Application) {
    let response = login(&app, "one@example.net", "secret").await;
    response.assert_redirect_to("/").assert_authenticated();
    app.get("/whoami")
        .with_cookies_from(&response)
        .await
        .assert_see("one@example.net org_only");
}

#[laravel::test(app = create)]
async fn an_apps_handler_gets_an_organization_the_sign_in_did_not_offer(app: Application) {
    let step = login(&app, "multi@example.net", "secret").await;
    post(&app, "/my/organization")
        .with_cookies_from(&step)
        .await
        .assert_see("not offered");
}

/// An email whose domain signs in through SSO: a new login through the connection WorkOS named,
/// with the email as `login_hint`, and the failed attempt doesn't count.
#[laravel::test(app = create)]
async fn sso_required_restarts_the_login_through_the_named_connection(app: Application) {
    let fake = FakeWorkos::current().await;
    fake.next_password_grant(Continue::SsoRequired(vec![
        "conn_sso".into(),
        "conn_other".into(),
    ]));
    let response = login(&app, "Ada@Example.net", "secret").await;

    response.assert_status(302).assert_guest();
    let query = authorize_query(response.header("location").expect("a redirect"));
    assert_eq!(query["connection_id"], "conn_sso");
    assert_eq!(query["login_hint"], "ada@example.net");
    response.assert_session_missing(PENDING_KEY);

    // Not a failed attempt: five more wrong passwords before the throttle.
    for _ in 0..5 {
        login(&app, "ada@example.net", "wrong")
            .await
            .assert_invalid_messages(&[("email", FAILED)]);
    }
}

/// A guest sent to log in from `/dashboard` lands back there after the SSO login.
#[laravel::test(app = create)]
async fn sso_required_keeps_the_intended_page(app: Application) {
    let guest = app.get("/dashboard").await;
    FakeWorkos::current()
        .await
        .next_password_grant(Continue::SsoRequired(vec!["conn_sso".into()]));
    let response = sign_in_with_password(&app, "ada@example.net", "secret")
        .from(&guest)
        .await;
    response.assert_session_where::<Value>(LOGIN_STATE_KEY, |login| {
        login["previous_url"] == "http://localhost/dashboard"
    });
}

#[laravel::test(app = create)]
async fn sso_required_gets_inertia_and_json_their_own_answers(app: Application) {
    let fake = FakeWorkos::current().await;
    fake.next_password_grant(Continue::SsoRequired(vec!["conn_sso".into()]));
    let inertia = login(&app, "ada@example.net", "secret")
        .header("x-inertia", "true")
        .await;
    inertia.assert_status(409);
    let location = inertia.header("x-inertia-location").expect("a location");
    assert_eq!(authorize_query(location)["connection_id"], "conn_sso");

    fake.next_password_grant(Continue::SsoRequired(vec!["conn_sso".into()]));
    let json = login_json(&app, "ada@example.net", "secret").await;
    json.assert_ok().assert_json_path("next", "sso");
    let redirect = json.json()["redirect"].as_str().unwrap().to_owned();
    assert_eq!(authorize_query(&redirect)["connection_id"], "conn_sso");
}

#[laravel::test(app = create)]
async fn auth_methods_required_goes_to_the_login_page_with_the_allowed_methods(app: Application) {
    let fake = FakeWorkos::current().await;
    fake.next_password_grant(Continue::AuthMethods(vec![
        ("password".into(), false),
        ("google_oauth".into(), true),
    ]));
    let response = login(&app, "ada@example.net", "secret").await;
    response
        .assert_redirect_to("/login")
        .assert_guest()
        .assert_invalid_messages(&[(
            "email",
            "Your organization requires a different sign-in method.",
        )])
        .assert_session_has(
            signin::AUTH_METHODS_FLASH,
            json!({ "google_oauth": true, "password": false }),
        );

    fake.next_password_grant(Continue::AuthMethods(vec![("magic_auth".into(), true)]));
    login_json(&app, "ada@example.net", "secret")
        .await
        .assert_status(422)
        .assert_json_path("next", "methods")
        .assert_json_path("auth_methods", json!({ "magic_auth": true }))
        .assert_json_path(
            "errors.email",
            json!(["Your organization requires a different sign-in method."]),
        );
}
