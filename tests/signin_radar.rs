//! C8: Radar. `signals_id` passes through on password sign-in, sign-up and magic codes;
//! `radar_auth_attempt_id` goes from `create_user` and `create_magic_auth` to the grant; a
//! `radar_email_challenge` is step `radar`, answered on `POST {prefix}/radar-challenge` (and
//! `signin::radar_challenge`); `policy_denied` is a generic refusal. Against `FakeWorkos`, for
//! plain forms, Inertia and JSON. Radar for the API is a WorkOS preview: these answers are
//! modelled on the reference, not measured.
#![cfg(all(feature = "testing", feature = "signin"))]

use http::Method;
use laravel::Application;
use laravel::auth::Authenticate;
use laravel::config::Env;
use laravel::foundation::ApplicationBuilder;
use laravel::http::{Json, Request};
use laravel::testing::{MakesHttpRequests, TestRequest, TestResponse};
use laravel_workos::signin::{self, PENDING_KEY, PendingSignIn, Props, Step};
use laravel_workos::store::{MemoryStore, WorkosUser};
use laravel_workos::testing::{Continue, FakeWorkos, PendingBuilder, TestWorkos, profile};
use laravel_workos::{Member, WithWorkos};
use serde_json::{Value, json};

const CLIENT: &str = "client_test";
const AUTHENTICATE: &str = "/user_management/authenticate";
const RADAR_GRANT: &str = "urn:workos:oauth:grant-type:radar-email-challenge:code";
const ADA: &str = "ada@example.net";
const MULTI: &str = "multi@example.net";
const PAGE: &str = "/sign-in/radar";
const DENIED: &str = "We couldn't sign you in. Please contact support.";
const SIGNALS: &str = "signals_browser_1";

/// The app's sign-in pages: their props as JSON.
async fn sign_in_page(
    pending: Option<PendingSignIn>,
    request: Request,
) -> laravel::Result<Json<Props>> {
    Ok(Json(signin::props(&request, pending.as_ref()).await?))
}

async fn page() -> &'static str {
    "page"
}

async fn whoami(member: Member<WorkosUser>) -> String {
    format!(
        "{} {}",
        member.email,
        member.organization().unwrap_or("no organization")
    )
}

/// An app's own Radar form on `signin::radar_challenge`.
async fn my_code(request: Request) -> laravel::Result<String> {
    match signin::radar_challenge(request, "000000").await {
        Ok(_) => Ok("signed in".to_owned()),
        Err(error) => Ok(format!("{error}; start again: {}", error.ends_pending())),
    }
}

fn builder(vars: &[(&str, &str)]) -> ApplicationBuilder {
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
            ("WORKOS_SIGNIN_LOGIN_PAGE", "/sign-in"),
            ("WORKOS_SIGNIN_RADAR_PAGE", PAGE),
        ]
        .iter()
        .chain(vars)
        .map(|(key, value)| ((*key).to_owned(), (*value).to_owned()))
        .collect(),
    );
    let fake = FakeWorkos::new(CLIENT)
        .user_with_password(profile("user_ada", ADA), "secret")
        .user_with_password(profile("user_multi", MULTI), "secret")
        .organizations("user_multi", [("org_a", "Acme"), ("org_b", "Beta")]);
    let builder = Application::configure()
        .replace_env(env)
        .with_workos::<MemoryStore>()
        .with_routing(|routing, _| {
            routing.web(|r| {
                r.get("/", page);
                r.get("/sign-in", sign_in_page);
                r.get(PAGE, sign_in_page);
                r.get("/dashboard", page).middleware(Authenticate);
                r.get("/whoami", whoami);
                r.post("/my/code", my_code);
            });
        });
    TestWorkos::install(builder, &fake)
}

fn create() -> Application {
    builder(&[]).create()
}

fn create_with_sign_up() -> Application {
    builder(&[
        ("WORKOS_SIGNIN_REGISTER", "true"),
        ("WORKOS_SIGNIN_MAGIC_CODE", "true"),
    ])
    .create()
}

/// A same-origin form post.
fn post(app: &Application, uri: &str) -> TestRequest {
    app.post(uri).header("sec-fetch-site", "same-origin")
}

/// Password sign-in for `email`, which Radar challenges: the response at the step.
async fn at_step(app: &Application, email: &str) -> TestResponse {
    FakeWorkos::current()
        .await
        .next_password_grant(Continue::Radar);
    let response = post(app, "/workos/login")
        .form([
            ("email", email),
            ("password", "secret"),
            ("signals_id", SIGNALS),
        ])
        .await;
    response.assert_redirect_to(PAGE);
    response
}

fn code(app: &Application, at: &TestResponse, code: &str) -> TestRequest {
    post(app, "/workos/radar-challenge")
        .from(PAGE)
        .with_cookies_from(at)
        .form([("code", code)])
}

fn pending_of(response: &TestResponse) -> Value {
    let mut pending = Value::Null;
    response.assert_session_where::<Value>(PENDING_KEY, |state| {
        pending = state.clone();
        true
    });
    pending
}

fn bodies(fake: &FakeWorkos, method: Method, path: &str) -> Vec<Value> {
    fake.requests()
        .into_iter()
        .filter(|r| r.method == method && r.path == path)
        .map(|r| r.body.unwrap_or(Value::Null))
        .collect()
}

fn grants(fake: &FakeWorkos, grant_type: &str) -> Vec<Value> {
    bodies(fake, Method::POST, AUTHENTICATE)
        .into_iter()
        .filter(|body| body["grant_type"] == grant_type)
        .collect()
}

fn policy_denied() -> Value {
    json!({
        "code": "policy_denied",
        "message": "Blocked by Radar.",
        "radar_detection_id": "radar_detection_1",
    })
}

// ---------------------------------------------------------------------------------------------
// The acceptance path: a Radar email challenge round trip.
// ---------------------------------------------------------------------------------------------

#[laravel::test(app = create)]
async fn a_radar_challenge_round_trip(app: Application) {
    let fake = FakeWorkos::current().await;
    let at = at_step(&app, ADA).await;
    at.assert_guest();

    // The password grant carried the browser's signals and the visitor's IP and agent.
    let password = grants(&fake, "password");
    assert_eq!(password.len(), 1);
    assert_eq!(password[0]["signals_id"], SIGNALS);
    assert!(password[0]["ip_address"].is_string());

    // The step's page: step `radar`, and the challenge kept server-side only.
    let page = app.get(PAGE).with_cookies_from(&at).await;
    page.assert_ok()
        .assert_json_path("step", "radar")
        .assert_json_path("email", ADA);
    assert!(
        !page.text().contains("radar_challenge_fake"),
        "{}",
        page.text()
    );
    let pending = pending_of(&at);
    let challenge = pending["radar_challenge_id"].as_str().unwrap().to_owned();
    assert!(
        challenge.starts_with("radar_challenge_fake_"),
        "{challenge}"
    );

    // The emailed code signs in.
    let emailed = fake.last_radar_code(ADA).expect("Radar emailed a code");
    let signed_in = code(&app, &page, &emailed)
        .header("user-agent", "TestBrowser/1.0")
        .await;
    signed_in.assert_redirect_to("/");
    signed_in.assert_authenticated();
    signed_in.assert_session_missing(PENDING_KEY);

    let radar = grants(&fake, RADAR_GRANT);
    assert_eq!(radar.len(), 1);
    assert_eq!(radar[0]["code"], emailed.as_str());
    assert_eq!(radar[0]["radar_challenge_id"], challenge.as_str());
    assert!(
        radar[0]["pending_authentication_token"]
            .as_str()
            .unwrap()
            .starts_with("pending_fake_")
    );
    assert_eq!(radar[0]["user_agent"], "TestBrowser/1.0");
    assert!(radar[0]["ip_address"].is_string());

    app.get("/dashboard")
        .with_cookies_from(&signed_in)
        .await
        .assert_ok();
}

#[laravel::test(app = create)]
async fn the_json_answers(app: Application) {
    let fake = FakeWorkos::current().await;
    fake.next_password_grant(Continue::Radar);
    fake.next_code("654321");
    let at = post(&app, "/workos/login")
        .json(json!({ "email": ADA, "password": "secret", "signals_id": SIGNALS }))
        .await;
    at.assert_ok()
        .assert_json_path("next", "radar")
        .assert_json_path("step", "radar");
    assert!(!at.text().contains("pending_fake_"), "no token in JSON");
    assert!(
        !at.text().contains("radar_challenge_fake"),
        "no challenge in JSON"
    );

    let wrong = post(&app, "/workos/radar-challenge")
        .with_cookies_from(&at)
        .json(json!({ "code": "000000" }))
        .await;
    wrong.assert_status(422).assert_json_path(
        "errors.code",
        json!(["The code is invalid or has expired."]),
    );

    let right = post(&app, "/workos/radar-challenge")
        .with_cookies_from(&wrong)
        .json(json!({ "code": "654321" }))
        .await;
    right
        .assert_ok()
        .assert_json_path("next", Value::Null)
        .assert_json_path("redirect", "/");
    right.assert_authenticated();
}

#[laravel::test(app = create)]
async fn inertia_gets_redirects_and_flashed_errors(app: Application) {
    let at = at_step(&app, ADA).await;
    let wrong = code(&app, &at, "000000").header("x-inertia", "true").await;
    wrong
        .assert_redirect_to(PAGE)
        .assert_invalid_messages(&[("code", "The code is invalid or has expired.")]);
    code(&app, &wrong, "123456")
        .header("x-inertia", "true")
        .await
        .assert_redirect_to("/");
}

#[laravel::test(app = create)]
async fn a_user_in_several_organizations_picks_one_after_the_code(app: Application) {
    let at = at_step(&app, MULTI).await;
    let picked = code(&app, &at, "123456").await;
    picked.assert_redirect_to("/sign-in");
    picked.assert_guest();
    assert_eq!(pending_of(&picked)["step"], "organization");

    let signed_in = post(&app, "/workos/organization")
        .with_cookies_from(&picked)
        .form([("organization_id", "org_a")])
        .await;
    signed_in.assert_redirect_to("/");
    app.get("/whoami")
        .with_cookies_from(&signed_in)
        .await
        .assert_see("multi@example.net org_a");
}

// ---------------------------------------------------------------------------------------------
// The wrong-code limit, the throttle, and the step guard.
// ---------------------------------------------------------------------------------------------

#[laravel::test(app = create)]
async fn the_third_wrong_code_ends_the_sign_in(app: Application) {
    let fake = FakeWorkos::current().await;
    let mut cookies = at_step(&app, ADA).await;
    for failures in 1..=2 {
        let wrong = code(&app, &cookies, "000000").await;
        wrong.assert_redirect_back_with_errors(&["code"]);
        assert_eq!(pending_of(&wrong)["failures"], failures);
        cookies = wrong;
    }
    let third = code(&app, &cookies, "000000").await;
    third
        .assert_redirect_to("/sign-in")
        .assert_invalid_messages(&[("email", "Too many attempts. Please start again.")]);
    third.assert_session_missing(PENDING_KEY);

    let late = code(&app, &third, "123456").await;
    late.assert_redirect_to("/sign-in")
        .assert_invalid_messages(&[("email", "Your sign-in expired. Please start again.")]);
    late.assert_guest();
    assert_eq!(grants(&fake, RADAR_GRANT).len(), 3, "within WorkOS's own 3");
}

#[laravel::test(app = create)]
async fn codes_are_throttled_to_five_a_minute_per_email(app: Application) {
    // Each try starts from a fresh pending sign-in WorkOS no longer knows.
    let session = PendingBuilder::new(Step::Radar, "Ada@Example.net")
        .radar_challenge("radar_challenge_gone")
        .session();
    for _ in 0..5 {
        post(&app, "/workos/radar-challenge")
            .with_session(session.clone())
            .form([("code", "123456")])
            .await
            .assert_invalid_messages(&[("email", "Your sign-in expired. Please start again.")]);
    }
    post(&app, "/workos/radar-challenge")
        .from(PAGE)
        .with_session(session)
        .form([("code", "123456")])
        .await
        .assert_redirect_back_with_errors(&["code"])
        .assert_invalid_messages(&[("code", "Too many login attempts. Please try again in")]);
}

#[laravel::test(app = create)]
async fn without_a_pending_sign_in_or_on_another_step(app: Application) {
    post(&app, "/workos/radar-challenge")
        .form([("code", "123456")])
        .await
        .assert_redirect_to("/sign-in")
        .assert_invalid_messages(&[("email", "Your sign-in expired. Please start again.")]);

    let two_factor = PendingBuilder::new(Step::TwoFactor, ADA)
        .factor("auth_factor_fake")
        .session();
    post(&app, "/workos/radar-challenge")
        .with_session(two_factor.clone())
        .form([("code", "123456")])
        .await
        .assert_redirect_to("/sign-in");
    post(&app, "/workos/radar-challenge")
        .with_session(two_factor)
        .json(json!({ "code": "123456" }))
        .await
        .assert_status(409)
        .assert_json_path("next", "two-factor");
    assert!(grants(&FakeWorkos::current().await, RADAR_GRANT).is_empty());
}

#[laravel::test(app = create)]
async fn the_library_call_reports_a_wrong_code(app: Application) {
    let at = at_step(&app, ADA).await;
    let response = post(&app, "/my/code").with_cookies_from(&at).await;
    response.assert_see("the code is invalid or has expired; start again: false");
    assert_eq!(pending_of(&response)["failures"], 1);

    post(&app, "/my/code")
        .await
        .assert_see("the pending sign-in expired; start again: true");
}

// ---------------------------------------------------------------------------------------------
// Blocked: `policy_denied` is a generic refusal.
// ---------------------------------------------------------------------------------------------

#[laravel::test(app = create)]
async fn a_blocked_sign_in_is_a_generic_error(app: Application) {
    let fake = FakeWorkos::current().await;
    fake.next_password_grant(Continue::PolicyDenied);
    let blocked = post(&app, "/workos/login")
        .from("/sign-in")
        .form([("email", ADA), ("password", "secret")])
        .await;
    blocked
        .assert_redirect_to("/sign-in")
        .assert_invalid_messages(&[("email", DENIED)]);
    blocked.assert_guest();
    blocked.assert_session_missing(PENDING_KEY);

    // JSON: the framework's 422.
    fake.next_password_grant(Continue::PolicyDenied);
    post(&app, "/workos/login")
        .json(json!({ "email": ADA, "password": "secret" }))
        .await
        .assert_status(422)
        .assert_json_path("errors.email", json!([DENIED]));

    // A block isn't a wrong password: it doesn't count toward the login throttle.
    for _ in 0..4 {
        fake.next_password_grant(Continue::PolicyDenied);
        post(&app, "/workos/login")
            .form([("email", ADA), ("password", "secret")])
            .await
            .assert_invalid_messages(&[("email", DENIED)]);
    }
    post(&app, "/workos/login")
        .form([("email", ADA), ("password", "secret")])
        .await
        .assert_redirect_to("/")
        .assert_authenticated();
}

#[laravel::test(app = create)]
async fn a_block_at_the_step_ends_the_sign_in(app: Application) {
    let fake = FakeWorkos::current().await;
    let at = at_step(&app, ADA).await;
    fake.reply_once(Method::POST, AUTHENTICATE, 403, policy_denied());
    let blocked = code(&app, &at, "123456").await;
    blocked
        .assert_redirect_to("/sign-in")
        .assert_invalid_messages(&[("email", DENIED)]);
    blocked.assert_session_missing(PENDING_KEY);
    blocked.assert_guest();
}

#[laravel::test(app = create_with_sign_up)]
async fn a_blocked_sign_up_is_a_generic_error(app: Application) {
    let fake = FakeWorkos::current().await;
    fake.reply_once(Method::POST, "/user_management/users", 403, policy_denied());
    let blocked = post(&app, "/workos/register")
        .form([
            ("email", "newcomer@example.net"),
            ("password", "a long passphrase"),
            ("password_confirmation", "a long passphrase"),
        ])
        .await;
    blocked.assert_invalid_messages(&[("email", DENIED)]);
    blocked.assert_guest();
    assert!(grants(&fake, "password").is_empty());
}

// ---------------------------------------------------------------------------------------------
// `signals_id` and `radar_auth_attempt_id` on sign-up and magic codes.
// ---------------------------------------------------------------------------------------------

#[laravel::test(app = create_with_sign_up)]
async fn sign_up_sends_the_signals_with_create_user_and_the_attempt_with_the_grant(
    app: Application,
) {
    let fake = FakeWorkos::current().await;
    post(&app, "/workos/register")
        .form([
            ("email", "newcomer@example.net"),
            ("password", "a long passphrase"),
            ("password_confirmation", "a long passphrase"),
            ("signals_id", SIGNALS),
        ])
        .await
        .assert_redirect_to("/sign-in");

    let created = bodies(&fake, Method::POST, "/user_management/users");
    assert_eq!(created.len(), 1);
    assert_eq!(created[0]["signals_id"], SIGNALS);
    assert!(created[0]["ip_address"].is_string());

    // As WorkOS's sign-up example: the grant carries Radar's attempt, not the signals again.
    let password = grants(&fake, "password");
    assert_eq!(password.len(), 1);
    assert!(
        password[0]["radar_auth_attempt_id"]
            .as_str()
            .is_some_and(|id| id.starts_with("radar_auth_attempt_fake_")),
        "{}",
        password[0]
    );
    assert_eq!(password[0]["signals_id"], Value::Null);
}

#[laravel::test(app = create_with_sign_up)]
async fn magic_codes_send_the_signals_and_thread_the_attempt(app: Application) {
    let fake = FakeWorkos::current().await;
    let sent = post(&app, "/workos/magic-code")
        .form([("email", ADA), ("signals_id", SIGNALS)])
        .await;
    sent.assert_redirect_to("/sign-in");

    let created = bodies(&fake, Method::POST, "/user_management/magic_auth");
    assert_eq!(created.len(), 1);
    assert_eq!(created[0]["signals_id"], SIGNALS);

    let code = fake.last_magic_code(ADA).unwrap();
    post(&app, "/workos/magic-code/verify")
        .with_cookies_from(&sent)
        .form([("code", code.as_str())])
        .await
        .assert_redirect_to("/");
    let magic = grants(&fake, "urn:workos:oauth:grant-type:magic-auth:code");
    assert_eq!(magic.len(), 1);
    assert_eq!(
        magic[0]["radar_auth_attempt_id"],
        "radar_auth_attempt_magic_auth_fake_1"
    );
}

#[laravel::test(app = create_with_sign_up)]
async fn a_blocked_magic_code_still_answers_sent(app: Application) {
    // Enumeration-safe like C3's other refusals: a Radar rule that fires only for existing
    // accounts must not tell them apart. The block is logged.
    let fake = FakeWorkos::current().await;
    fake.reply_once(
        Method::POST,
        "/user_management/magic_auth",
        403,
        policy_denied(),
    );
    let sent = post(&app, "/workos/magic-code")
        .form([("email", ADA)])
        .await;
    sent.assert_redirect_to("/sign-in");
    sent.assert_session_has("status", "We sent a code to your email.");
    assert_eq!(pending_of(&sent)["step"], "magic-code");
}

#[laravel::test(app = create)]
async fn a_blank_signals_id_is_left_out(app: Application) {
    let fake = FakeWorkos::current().await;
    post(&app, "/workos/login")
        .form([("email", ADA), ("password", "secret"), ("signals_id", "")])
        .await
        .assert_redirect_to("/");
    assert_eq!(grants(&fake, "password")[0]["signals_id"], Value::Null);
}
