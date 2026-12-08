//! C5: password reset through the `signin` routes, against `FakeWorkos`. `POST
//! /workos/forgot-password` always answers "sent", throttles per email and IP, and dispatches
//! `PasswordResetLinkCreated` only with `WORKOS_EMAILS=app`; `POST /workos/reset-password` maps a
//! bad or used token to `passwords.token`, keeps WorkOS's strength messages, and ends the user's
//! WorkOS sessions, so a signed-in browser is logged out at its next refresh. C10:
//! `signin::create_password_reset` from a console command, without a request or a throttle.
#![cfg(all(feature = "testing", feature = "signin"))]

use laravel::Application;
use laravel::config::Env;
use laravel::console::{Console, command};
use laravel::foundation::ApplicationBuilder;
use laravel::testing::{MakesConsoleRequests, MakesHttpRequests, TestRequest, TestResponse};
use laravel_workos::events::SessionInvalidated;
use laravel_workos::session::SESSION_KEY;
use laravel_workos::signin::{self, PasswordResetLinkCreated, SignInError};
use laravel_workos::store::MemoryStore;
use laravel_workos::testing::{FakeWorkos, TestWorkos, TokenBuilder, profile, session_with_tokens};
use laravel_workos::{Member, Reason, WithWorkos, WorkosUser};
use serde_json::json;

const CLIENT: &str = "client_test";
const TAYLOR: &str = "taylor@example.net";
const FORGOT: &str = "/workos/forgot-password";
const RESET: &str = "/workos/reset-password";

/// `member <email>` or `guest`.
async fn home(member: Option<Member<WorkosUser>>) -> String {
    member.map_or_else(|| "guest".to_owned(), |m| format!("member {}", m.email))
}

/// An app's own "email me a reset link" for an address, through the library.
async fn library_send(request: laravel::http::Request) -> laravel::Result<&'static str> {
    signin::send_reset_link(&request, "Taylor@Example.net ").await?;
    Ok("sent")
}

/// A console command's "set your password" email (C10): no request, so no throttle, and it says
/// when WorkOS has no user with the email.
#[command("test:reset-link")]
async fn reset_link_command(console: &mut Console) -> laravel::Result<u8> {
    let email = console.ask("Email").await?;
    match signin::create_password_reset(&email).await? {
        Some(reset) => {
            console.line(format!(
                "sent to {} ({}) {}",
                reset.email, reset.workos_id, reset.url
            ));
            Ok(0)
        }
        None => {
            console.line(format!("no WorkOS user for {email}"));
            Ok(1)
        }
    }
}

/// The library's reset with a bad token, as the app would see it.
async fn library_reset() -> String {
    match signin::reset_password("reset_nope", "a-new-password").await {
        Err(SignInError::InvalidResetToken) => "invalid token".to_owned(),
        other => format!("{other:?}"),
    }
}

/// The library's reset with the `token` query parameter: whether WorkOS verified the email.
async fn library_reset_verifies(request: laravel::http::Request) -> String {
    let token = request
        .uri()
        .query()
        .and_then(|q| q.strip_prefix("token="))
        .unwrap_or_default()
        .to_owned();
    match signin::reset_password(&token, "a-new-password").await {
        Ok(profile) => format!("verified={}", profile.email_verified),
        Err(error) => format!("{error:?}"),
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
            ("APP_URL", "http://localhost"),
            ("WORKOS_CLIENT_ID", CLIENT),
            ("WORKOS_API_KEY", "sk_test_123"),
            ("WORKOS_REDIRECT_URL", "http://localhost/workos/callback"),
        ]
        .iter()
        .chain(vars)
        .map(|(key, value)| ((*key).to_owned(), (*value).to_owned()))
        .collect(),
    );
    let builder = Application::configure()
        .replace_env(env)
        .with_workos::<MemoryStore>()
        .with_commands(|commands, _| {
            commands.discover(env!("CARGO_CRATE_NAME"));
        })
        .with_routing(|routing, _| {
            routing.web(|r| {
                r.get("/", home);
                r.post("/library/send", library_send);
                r.post("/library/reset", library_reset);
                r.post("/library/reset-verifies", library_reset_verifies);
            });
        });
    let fake = FakeWorkos::new(CLIENT).user(profile("user_01", TAYLOR).unverified());
    TestWorkos::install(builder, &fake)
}

fn create() -> Application {
    builder(&[]).create()
}

fn create_app_emails() -> Application {
    builder(&[
        ("WORKOS_EMAILS", "app"),
        ("WORKOS_SIGNIN_RESET_PASSWORD_PAGE", "/senha/nova?lang=pt"),
        ("WORKOS_SIGNIN_LOGIN_PAGE", "/entrar"),
    ])
    .create()
}

fn create_with_locale() -> Application {
    builder(&[("WORKOS_LOCALE", "pt-BR")]).create()
}

fn create_without_password() -> Application {
    builder(&[("WORKOS_SIGNIN_PASSWORD", "false")]).create()
}

/// A same-origin form POST from `page` (passes CSRF; "back" is `page`).
fn post_from(app: &Application, path: &str, page: &str) -> TestRequest {
    app.post(path)
        .header("referer", format!("http://localhost{page}"))
        .header("sec-fetch-site", "same-origin")
}

async fn forgot(app: &Application, email: &str) -> TestResponse {
    post_from(app, FORGOT, "/forgot-password")
        .form([("email", email)])
        .await
}

async fn reset(app: &Application, token: &str, password: &str, confirmation: &str) -> TestResponse {
    post_from(app, RESET, "/reset-password")
        .form([
            ("token", token),
            ("email", TAYLOR),
            ("password", password),
            ("password_confirmation", confirmation),
        ])
        .await
}

async fn fake() -> FakeWorkos {
    FakeWorkos::current().await
}

fn reset_requests(fake: &FakeWorkos) -> usize {
    fake.count(http::Method::POST, "/user_management/password_reset")
}

fn confirm_requests(fake: &FakeWorkos) -> usize {
    fake.count(
        http::Method::POST,
        "/user_management/password_reset/confirm",
    )
}

// ---------------------------------------------------------------- forgot-password

#[laravel::test(app = create)]
async fn a_known_and_an_unknown_email_get_the_same_answer(app: Application) {
    let known = forgot(&app, TAYLOR).await;
    let unknown = forgot(&app, "nobody@example.net").await;

    for response in [&known, &unknown] {
        response
            .assert_redirect_to("http://localhost/forgot-password")
            .assert_session_has("status", "We have emailed your password reset link.")
            .assert_session_missing("errors");
    }
    let fake = fake().await;
    assert_eq!(reset_requests(&fake), 2, "both reached WorkOS");
    assert!(fake.last_password_reset(TAYLOR).is_some());
    assert!(fake.last_password_reset("nobody@example.net").is_none());
}

#[laravel::test(app = create)]
async fn json_gets_fortify_s_message(app: Application) {
    post_from(&app, FORGOT, "/forgot-password")
        .header("accept", "application/json")
        .json(json!({ "email": "nobody@example.net" }))
        .await
        .assert_ok()
        .assert_exact_json(json!({ "message": "We have emailed your password reset link." }));
}

#[laravel::test(app = create)]
async fn a_second_link_for_the_same_email_within_a_minute_is_refused(app: Application) {
    forgot(&app, TAYLOR).await.assert_session_missing("errors");
    // The same address, typed differently.
    let again = forgot(&app, "TAYLOR@example.net").await;
    again.assert_redirect_back_with_errors(&["email"]);
    assert_eq!(reset_requests(&fake().await), 1, "no second WorkOS call");

    // An unknown email is throttled the same way.
    forgot(&app, "nobody@example.net")
        .await
        .assert_session_missing("errors");
    forgot(&app, "nobody@example.net")
        .await
        .assert_redirect_back_with_errors(&["email"]);

    app.travel(std::time::Duration::from_secs(61));
    forgot(&app, TAYLOR).await.assert_session_missing("errors");
    assert_eq!(reset_requests(&fake().await), 3);
}

#[laravel::test(app = create)]
async fn the_throttle_answers_json_with_passwords_throttled(app: Application) {
    forgot(&app, TAYLOR).await;
    post_from(&app, FORGOT, "/forgot-password")
        .header("accept", "application/json")
        .json(json!({ "email": TAYLOR }))
        .await
        .assert_status(422)
        .assert_json(json!({
            "message": "Please wait before retrying.",
            "errors": { "email": ["Please wait before retrying."] },
        }));
}

/// WorkOS's own limit (3 a minute per email) reads like ours.
#[laravel::test(app = create)]
async fn workos_s_rate_limit_is_passwords_throttled(app: Application) {
    fake().await.reply_once(
        http::Method::POST,
        "/user_management/password_reset",
        429,
        json!({ "code": "too_many_requests", "message": "Rate limit exceeded." }),
    );
    forgot(&app, TAYLOR)
        .await
        .assert_redirect_back_with_errors(&["email"])
        .assert_invalid_messages(&[("email", "Please wait before retrying.")]);
}

/// A WorkOS outage isn't hidden behind "sent".
#[laravel::test(app = create)]
async fn a_workos_outage_keeps_its_status(app: Application) {
    fake().await.reply_once(
        http::Method::POST,
        "/user_management/password_reset",
        503,
        json!({ "message": "down" }),
    );
    forgot(&app, TAYLOR).await.assert_status(502);
}

#[laravel::test(app = create)]
async fn six_requests_per_ip_a_minute(app: Application) {
    for n in 0..6 {
        forgot(&app, &format!("user{n}@example.net"))
            .await
            .assert_session_missing("errors");
    }
    forgot(&app, "user6@example.net")
        .await
        .assert_redirect_back_with_errors(&["email"]);
    assert_eq!(reset_requests(&fake().await), 6);
    // Another client isn't affected.
    post_from(&app, FORGOT, "/forgot-password")
        .with_ip([203, 0, 113, 7])
        .form([("email", "user6@example.net")])
        .await
        .assert_session_missing("errors");
}

#[laravel::test(app = create)]
async fn an_invalid_email_fails_validation_without_calling_workos(app: Application) {
    forgot(&app, "not-an-email")
        .await
        .assert_redirect_back_with_errors(&["email"]);
    assert_eq!(reset_requests(&fake().await), 0);
}

#[laravel::test(app = create)]
async fn an_inertia_visit_is_redirected_back_with_the_status(app: Application) {
    post_from(&app, FORGOT, "/forgot-password")
        .header("x-inertia", "true")
        .json(json!({ "email": TAYLOR }))
        // Inertia's client sends JSON, but accepts HTML.
        .header("accept", "text/html, application/xhtml+xml")
        .header("x-requested-with", "XMLHttpRequest")
        .await
        .assert_redirect_to("http://localhost/forgot-password")
        .assert_session_has("status", "We have emailed your password reset link.");
}

#[laravel::test(app = create)]
async fn workos_sends_the_email_by_default(app: Application) {
    let events = laravel::event::fake();
    forgot(&app, TAYLOR).await;
    assert!(events.dispatched::<PasswordResetLinkCreated>().is_empty());
    let request = &fake().await.requests()[0];
    assert_eq!(
        request.body.as_ref().unwrap()["email"],
        json!(TAYLOR),
        "{request:?}"
    );
}

#[laravel::test(app = create_with_locale)]
async fn the_locale_goes_to_workos(app: Application) {
    forgot(&app, TAYLOR).await;
    let request = &fake().await.requests()[0];
    assert_eq!(request.body.as_ref().unwrap()["locale"], json!("pt-BR"));
}

#[laravel::test(app = create_app_emails)]
async fn app_emails_get_the_event_with_the_app_s_reset_page(app: Application) {
    let events = laravel::event::fake();
    forgot(&app, "Taylor@Example.net").await;

    let link = fake().await.last_password_reset(TAYLOR).unwrap();
    let dispatched = events.dispatched::<PasswordResetLinkCreated>();
    assert_eq!(dispatched.len(), 1);
    assert_eq!(dispatched[0].email, TAYLOR);
    assert_eq!(dispatched[0].token, link.token);
    assert_eq!(
        dispatched[0].url,
        format!("http://localhost/senha/nova?lang=pt&token={}", link.token)
    );
    let debug = format!("{:?}", dispatched[0]);
    assert!(
        !debug.contains(&link.token),
        "the token stays out of logs: {debug}"
    );
}

#[laravel::test(app = create_app_emails)]
async fn app_emails_dispatch_nothing_for_an_unknown_email(app: Application) {
    let events = laravel::event::fake();
    forgot(&app, "nobody@example.net")
        .await
        .assert_session_has("status", "We have emailed your password reset link.");
    assert!(events.dispatched::<PasswordResetLinkCreated>().is_empty());
}

#[laravel::test(app = create)]
async fn a_signed_in_member_is_sent_home_by_the_guest_route(app: Application) {
    let signed_in = laravel_workos::testing::sign_in(&app, "user_01").await;
    post_from(&app, FORGOT, "/forgot-password")
        .with_cookies_from(&signed_in)
        .form([("email", TAYLOR)])
        .await
        .assert_redirect();
    assert_eq!(reset_requests(&fake().await), 0);
}

#[laravel::test(app = create)]
async fn the_library_call_lowercases_and_throttles_too(app: Application) {
    post_from(&app, "/library/send", "/account")
        .await
        .assert_ok()
        .assert_see("sent");
    assert!(fake().await.last_password_reset(TAYLOR).is_some());
    post_from(&app, "/library/send", "/account")
        .header("accept", "application/json")
        .await
        .assert_status(422)
        .assert_json_path("errors.email", json!(["Please wait before retrying."]));
}

// ---------------------------------------------------------------- without a request (C10)

#[laravel::test(app = create)]
async fn a_console_command_sends_a_reset_link_without_a_throttle(app: Application) {
    let events = laravel::event::fake();
    for _ in 0..3 {
        app.command("test:reset-link")
            .expects_question("Email", "Taylor@Example.net ")
            .await
            .assert_successful()
            .assert_output_contains("sent to taylor@example.net (user_01)");
    }
    assert_eq!(reset_requests(&fake().await), 3);
    // WorkOS sends the email (the default), so nothing is dispatched.
    assert!(events.dispatched::<PasswordResetLinkCreated>().is_empty());
}

#[laravel::test(app = create)]
async fn a_console_command_learns_the_email_is_unknown(app: Application) {
    app.command("test:reset-link")
        .expects_question("Email", "nobody@example.net")
        .await
        .assert_exit_code(1)
        .assert_output_contains("no WorkOS user for nobody@example.net");
}

/// With `WORKOS_EMAILS=app` the event still goes out, with an absolute link from `APP_URL`.
#[laravel::test(app = create_app_emails)]
async fn a_console_command_dispatches_the_event_for_app_emails(app: Application) {
    let events = laravel::event::fake();
    app.command("test:reset-link")
        .expects_question("Email", TAYLOR)
        .await
        .assert_successful();

    let link = fake().await.last_password_reset(TAYLOR).unwrap();
    let url = format!("http://localhost/senha/nova?lang=pt&token={}", link.token);
    let dispatched = events.dispatched::<PasswordResetLinkCreated>();
    assert_eq!(dispatched.len(), 1);
    assert_eq!(dispatched[0].token, link.token);
    assert_eq!(dispatched[0].url, url);
}

/// In a test body (no request) the call returns the reset, and its `Debug` hides the secrets.
#[laravel::test(app = create)]
async fn create_password_reset_returns_the_reset(_app: Application) {
    let reset = signin::create_password_reset(TAYLOR)
        .await
        .unwrap()
        .expect("a known email");
    let link = fake().await.last_password_reset(TAYLOR).unwrap();
    assert_eq!(reset.token, link.token);
    assert_eq!(reset.workos_id, "user_01");
    assert_eq!(
        reset.url,
        format!("http://localhost/reset-password?token={}", link.token)
    );
    let debug = format!("{reset:?}");
    assert!(!debug.contains(&link.token), "{debug}");
    assert!(
        signin::create_password_reset("nobody@example.net")
            .await
            .unwrap()
            .is_none()
    );
}

/// WorkOS's own limit is still `ResetThrottled`.
#[laravel::test(app = create)]
async fn create_password_reset_maps_workos_s_rate_limit(_app: Application) {
    fake().await.reply_once(
        http::Method::POST,
        "/user_management/password_reset",
        429,
        json!({ "code": "rate_limit_exceeded", "message": "Slow down." }),
    );
    assert!(matches!(
        signin::create_password_reset(TAYLOR).await,
        Err(SignInError::ResetThrottled)
    ));
}

// ---------------------------------------------------------------- reset-password

#[laravel::test(app = create)]
async fn a_reset_goes_to_the_login_page_signed_out(app: Application) {
    forgot(&app, TAYLOR).await;
    let token = fake().await.last_password_reset(TAYLOR).unwrap().token;

    let response = reset(&app, &token, "a-new-password", "a-new-password").await;

    response
        .assert_redirect_to("/login")
        .assert_session_has("status", "Your password has been reset.")
        .assert_guest();
    let fake = fake().await;
    let confirm = fake
        .requests()
        .into_iter()
        .find(|r| r.path == "/user_management/password_reset/confirm")
        .unwrap();
    assert_eq!(
        confirm.body.unwrap(),
        json!({ "token": token, "new_password": "a-new-password" })
    );
}

#[laravel::test(app = create_app_emails)]
async fn the_login_page_follows_the_config(app: Application) {
    forgot(&app, TAYLOR).await;
    let token = fake().await.last_password_reset(TAYLOR).unwrap().token;
    reset(&app, &token, "a-new-password", "a-new-password")
        .await
        .assert_redirect_to("/entrar");
}

#[laravel::test(app = create)]
async fn a_bad_token_and_a_used_token_are_passwords_token(app: Application) {
    reset(&app, "reset_nope", "a-new-password", "a-new-password")
        .await
        .assert_redirect_back_with_errors(&["email"])
        .assert_invalid_messages(&[("email", "This password reset token is invalid.")]);

    forgot(&app, TAYLOR).await;
    let token = fake().await.last_password_reset(TAYLOR).unwrap().token;
    reset(&app, &token, "a-new-password", "a-new-password")
        .await
        .assert_session_missing("errors");
    reset(&app, &token, "another-password", "another-password")
        .await
        .assert_redirect_back_with_errors(&["email"])
        .assert_invalid_messages(&[("email", "This password reset token is invalid.")]);
}

#[laravel::test(app = create)]
async fn a_bad_token_answers_json_422(app: Application) {
    post_from(&app, RESET, "/reset-password")
        .header("accept", "application/json")
        .json(json!({ "token": "reset_nope", "password": "a-new-password", "password_confirmation": "a-new-password" }))
        .await
        .assert_status(422)
        .assert_json(json!({
            "message": "This password reset token is invalid.",
            "errors": { "email": ["This password reset token is invalid."] },
        }));
}

#[laravel::test(app = create)]
async fn a_weak_password_keeps_workos_s_messages(app: Application) {
    forgot(&app, TAYLOR).await;
    let token = fake().await.last_password_reset(TAYLOR).unwrap().token;
    post_from(&app, RESET, "/reset-password")
        .header("x-inertia", "true")
        .json(json!({ "token": token, "password": "weak", "password_confirmation": "weak" }))
        // Inertia's client sends JSON, but accepts HTML.
        .header("accept", "text/html, application/xhtml+xml")
        .header("x-requested-with", "XMLHttpRequest")
        .await
        .assert_redirect_back_with_errors(&["password"])
        .assert_session_has(
            "errors",
            json!({ "default": { "password": [
                "The provided password does not meet the minimum length requirements. Please try a password with 10 or more characters.",
                "The provided password is not strong enough.",
            ] } }),
        );
    // The token still works after a refused password.
    reset(&app, &token, "a-new-password", "a-new-password")
        .await
        .assert_session_missing("errors");
}

#[laravel::test(app = create)]
async fn a_confirmation_mismatch_never_reaches_workos(app: Application) {
    reset(&app, "reset_any", "a-new-password", "something-else")
        .await
        .assert_redirect_back_with_errors(&["password"]);
    reset(&app, "", "a-new-password", "a-new-password")
        .await
        .assert_redirect_back_with_errors(&["token"]);
    assert_eq!(confirm_requests(&fake().await), 0);
}

#[laravel::test(app = create)]
async fn a_reset_answers_json_with_fortify_s_message(app: Application) {
    forgot(&app, TAYLOR).await;
    let token = fake().await.last_password_reset(TAYLOR).unwrap().token;
    post_from(&app, RESET, "/reset-password")
        .header("accept", "application/json")
        .json(json!({ "token": token, "password": "a-new-password", "password_confirmation": "a-new-password" }))
        .await
        .assert_ok()
        .assert_exact_json(json!({ "message": "Your password has been reset." }));
}

/// The test user starts unverified; a reset verifies the email, as WorkOS's does.
#[laravel::test(app = create)]
async fn a_reset_verifies_the_email(app: Application) {
    forgot(&app, TAYLOR).await;
    let token = fake().await.last_password_reset(TAYLOR).unwrap().token;
    post_from(
        &app,
        &format!("/library/reset-verifies?token={token}"),
        "/account",
    )
    .await
    .assert_ok()
    .assert_see("verified=true");
}

/// WorkOS ends every session of the user (C0 spike): the old refresh token answers
/// `invalid_grant`, so the browser that was signed in is logged out at its next refresh.
#[laravel::test(app = create)]
async fn a_reset_ends_the_user_s_sessions_so_the_next_refresh_logs_out(app: Application) {
    let events = laravel::event::fake();
    let signed_in = laravel_workos::testing::sign_in(&app, "user_01").await;
    signed_in.assert_authenticated();
    // The session's access token has expired, so its next request refreshes.
    let tokens = fake().await.issue(TokenBuilder::new("user_01").expired());

    forgot(&app, TAYLOR).await;
    let token = fake().await.last_password_reset(TAYLOR).unwrap().token;
    reset(&app, &token, "a-new-password", "a-new-password")
        .await
        .assert_session_missing("errors");

    let response = app
        .get("/")
        .with_cookies_from(&signed_in)
        .with_session(session_with_tokens(&tokens))
        .await;
    response.assert_redirect_to("/").assert_guest();
    response.assert_session_missing(SESSION_KEY);
    let invalidated = events.dispatched::<SessionInvalidated>();
    assert_eq!(invalidated.len(), 1);
    assert_eq!(invalidated[0].reason, Reason::RefreshTokenRevoked);
}

#[laravel::test(app = create)]
async fn the_reset_route_isn_t_guest_only(app: Application) {
    let signed_in = laravel_workos::testing::sign_in(&app, "user_01").await;
    forgot(&app, TAYLOR).await;
    let token = fake().await.last_password_reset(TAYLOR).unwrap().token;
    post_from(&app, RESET, "/reset-password")
        .with_cookies_from(&signed_in)
        .form([
            ("token", token.as_str()),
            ("password", "a-new-password"),
            ("password_confirmation", "a-new-password"),
        ])
        .await
        .assert_redirect_to("/login");
    assert_eq!(confirm_requests(&fake().await), 1);
}

#[laravel::test(app = create)]
async fn the_library_reset_returns_the_sign_in_error(app: Application) {
    post_from(&app, "/library/reset", "/account")
        .await
        .assert_ok()
        .assert_see("invalid token");
}

// ---------------------------------------------------------------- config

#[laravel::test(app = create_without_password)]
async fn the_routes_are_off_without_password_sign_in(app: Application) {
    forgot(&app, TAYLOR).await.assert_status(404);
    reset(&app, "t", "a-new-password", "a-new-password")
        .await
        .assert_status(404);
}
