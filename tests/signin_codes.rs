//! C3: the email-verification step and its resend, and magic codes, through the real routes
//! against `FakeWorkos`, for plain forms, Inertia and JSON.
#![cfg(all(feature = "testing", feature = "signin"))]

use http::Method;
use laravel::Application;
use laravel::auth::Authenticate;
use laravel::config::Env;
use laravel::foundation::ApplicationBuilder;
use laravel::testing::{MakesHttpRequests, TestResponse};
use laravel_workos::WithWorkos;
use laravel_workos::events::{SignedIn, UserRegistered};
use laravel_workos::session::{SESSION_KEY, TokenSet};
use laravel_workos::signin::{MagicCodeCreated, PENDING_KEY, PENDING_TTL, Step};
use laravel_workos::store::{MemoryStore, WorkosUser};
use laravel_workos::testing::{
    FakeWorkos, PendingBuilder, TestWorkos, profile, sign_in_with_password,
};
use serde_json::{Value, json};

const CLIENT: &str = "client_test";
const AUTHENTICATE: &str = "/user_management/authenticate";
const MAGIC_AUTH: &str = "/user_management/magic_auth";

const ADA: &str = "ada@example.net";
const GRACE: &str = "grace@example.net";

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
            ("WORKOS_SIGNIN_VERIFY_EMAIL_PAGE", "/sign-in/verify"),
        ]
        .iter()
        .chain(vars)
        .map(|(key, value)| ((*key).to_owned(), (*value).to_owned()))
        .collect(),
    );
    // Ada is verified; Grace hasn't verified her email yet.
    let fake = FakeWorkos::new(CLIENT)
        .user(profile("user_ada", ADA))
        .user_with_password(profile("user_grace", GRACE).unverified(), "secret");
    let builder = Application::configure()
        .replace_env(env)
        .with_workos::<MemoryStore>()
        .with_routing(|routing, _| {
            routing.web(|r| {
                r.get("/dashboard", dashboard).middleware(Authenticate);
            });
        });
    TestWorkos::install(builder, &fake)
}

async fn dashboard() -> &'static str {
    "dashboard"
}

/// Magic codes on.
fn create() -> Application {
    builder(&[("WORKOS_SIGNIN_MAGIC_CODE", "true")]).create()
}

/// The defaults: magic codes off.
fn create_default() -> Application {
    builder(&[]).create()
}

/// Magic codes on, and the app sends the emails.
fn create_app_emails() -> Application {
    builder(&[
        ("WORKOS_SIGNIN_MAGIC_CODE", "true"),
        ("WORKOS_EMAILS", "app"),
    ])
    .create()
}

fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

fn pending_of(response: &TestResponse) -> Value {
    let mut pending = Value::Null;
    response.assert_session_where::<Value>(PENDING_KEY, |state| {
        pending = state.clone();
        true
    });
    pending
}

fn user(id: &str, email: &str) -> WorkosUser {
    serde_json::from_value(json!({
        "id": id, "email": email, "name": null, "avatar_url": null, "email_verified": true,
    }))
    .unwrap()
}

/// A `verify-email` pending sign-in for Grace, as `email_verification_required` leaves it (no
/// user ID: the body has none), with the fake waiting for the code.
async fn grace_verifying() -> PendingBuilder {
    let fake = FakeWorkos::current().await;
    let (token, verification) = fake.pending_verification(GRACE);
    PendingBuilder::new(Step::VerifyEmail, GRACE)
        .token(token)
        .email_verification(verification)
}

// ---------------------------------------------------------------------------------------------
// The acceptance path: an unverified user → code → signed in.
// ---------------------------------------------------------------------------------------------

#[laravel::test(app = create)]
async fn an_unverified_user_signs_in_with_a_password_then_the_verification_code(app: Application) {
    let events = laravel::event::fake();
    let fake = FakeWorkos::current().await;

    // 1. The password is right, but WorkOS asks Grace to verify her email first.
    let verify = sign_in_with_password(&app, GRACE, "secret").await;
    verify.assert_redirect_to("/sign-in/verify");
    let pending = pending_of(&verify);
    assert_eq!(pending["step"], "verify-email");
    assert_eq!(pending["email"], GRACE);
    assert!(pending["email_verification_id"].as_str().is_some());
    verify.assert_guest();

    // 2. Enter the verification code: signed in.
    let code = fake.last_verification_code(GRACE).unwrap();
    let signed_in = app
        .post("/workos/email/verify")
        .with_cookies_from(&verify)
        .form([("code", code.as_str())])
        .await;
    signed_in.assert_redirect_to("/");
    signed_in.assert_session_missing(PENDING_KEY);
    signed_in.assert_session_where::<TokenSet>(SESSION_KEY, |tokens| {
        tokens.refresh_token.expose().starts_with("refresh_fake_")
    });
    signed_in.assert_authenticated_as(&user("user_grace", GRACE));
    assert_eq!(events.dispatched::<SignedIn>().len(), 1);

    app.get("/dashboard")
        .with_cookies_from(&signed_in)
        .await
        .assert_ok();
}

/// The emailed magic code proves the address: WorkOS verifies an unverified user and signs them
/// in, with no verification step (live run, `docs/research/live-signin.md`).
#[laravel::test(app = create)]
async fn an_unverified_user_signs_in_with_a_magic_code_which_verifies_the_email(app: Application) {
    let events = laravel::event::fake();
    let fake = FakeWorkos::current().await;

    // 1. Ask for a code.
    let sent = app
        .post("/workos/magic-code")
        .form([("email", "Grace@Example.net")])
        .await;
    sent.assert_redirect_to("/sign-in")
        .assert_session_has("status", "We sent a code to your email.");
    let pending = pending_of(&sent);
    assert_eq!(pending["step"], "magic-code");
    assert_eq!(pending["email"], GRACE, "the email is lowercased");
    let body = fake
        .requests()
        .into_iter()
        .rfind(|r| r.path == MAGIC_AUTH)
        .unwrap()
        .body
        .unwrap();
    assert_eq!(body["email"], GRACE);
    assert_eq!(body["ip_address"], "127.0.0.1");

    // 2. Enter it: signed in, verified, and no verification code was sent.
    let code = fake.last_magic_code(GRACE).unwrap();
    let signed_in = app
        .post("/workos/magic-code/verify")
        .with_cookies_from(&sent)
        .form([("code", code.as_str())])
        .await;
    signed_in.assert_redirect_to("/");
    signed_in.assert_session_missing(PENDING_KEY);
    signed_in.assert_authenticated_as(&user("user_grace", GRACE));
    assert!(fake.last_verification_code(GRACE).is_none());
    assert_eq!(events.dispatched::<SignedIn>().len(), 1);
    // WorkOS sent its own emails: no event for the app.
    assert!(events.dispatched::<MagicCodeCreated>().is_empty());
}

#[laravel::test(app = create)]
async fn a_verified_user_signs_in_with_a_magic_code_and_lands_on_the_intended_page(
    app: Application,
) {
    let guest = app.get("/dashboard").await;
    guest.assert_redirect();

    let sent = app
        .post("/workos/magic-code")
        .with_cookies_from(&guest)
        .form([("email", ADA)])
        .await;
    let code = FakeWorkos::current().await.last_magic_code(ADA).unwrap();
    let signed_in = app
        .post("/workos/magic-code/verify")
        .with_cookies_from(&sent)
        .form([("code", code.as_str())])
        .await;
    signed_in.assert_redirect_to("/dashboard");
    signed_in.assert_authenticated_as(&user("user_ada", ADA));
    signed_in.assert_session_missing("url.intended");
}

#[laravel::test(app = create)]
async fn the_json_answers(app: Application) {
    let fake = FakeWorkos::current().await;
    let sent = app
        .post("/workos/magic-code")
        .header("accept", "application/json")
        .json(json!({ "email": GRACE }))
        .await;
    sent.assert_ok();
    let body = sent.json();
    assert_eq!(body["next"], "magic-code");
    assert_eq!(body["step"], "magic-code");
    assert_eq!(body["email"], GRACE);
    assert_eq!(body["status"], "We sent a code to your email.");
    assert!(body.get("token").is_none() && !sent.text().contains("pending"));

    let code = fake.last_magic_code(GRACE).unwrap();
    let signed_in = app
        .post("/workos/magic-code/verify")
        .header("accept", "application/json")
        .with_cookies_from(&sent)
        .json(json!({ "code": code }))
        .await;
    signed_in
        .assert_ok()
        .assert_json(json!({ "next": null, "redirect": "/" }));
    signed_in.assert_authenticated_as(&user("user_grace", GRACE));
}

#[laravel::test(app = create)]
async fn the_email_verification_json_answers(app: Application) {
    let fake = FakeWorkos::current().await;
    let verify = sign_in_with_password(&app, GRACE, "secret")
        .header("accept", "application/json")
        .await;
    verify.assert_ok();
    assert_eq!(verify.json()["next"], "verify-email");
    assert!(
        !verify.text().contains("pending_fake"),
        "the pending token never reaches the client"
    );

    let wrong = app
        .post("/workos/email/verify")
        .header("accept", "application/json")
        .with_cookies_from(&verify)
        .json(json!({ "code": "000000" }))
        .await;
    wrong.assert_status(422).assert_json(json!({
        "message": "The code is invalid or has expired.",
        "errors": { "code": ["The code is invalid or has expired."] },
    }));

    let code = fake.last_verification_code(GRACE).unwrap();
    let signed_in = app
        .post("/workos/email/verify")
        .header("accept", "application/json")
        .with_cookies_from(&wrong)
        .json(json!({ "code": code }))
        .await;
    signed_in
        .assert_ok()
        .assert_json(json!({ "next": null, "redirect": "/" }));
    signed_in.assert_authenticated_as(&user("user_grace", GRACE));
}

#[laravel::test(app = create)]
async fn inertia_gets_redirects_and_flashed_errors(app: Application) {
    let pending = grace_verifying().await;
    let wrong = app
        .post("/workos/email/verify")
        .header("x-inertia", "true")
        .from("/sign-in/verify")
        .with_session(pending.session())
        .form([("code", "000000")])
        .await;
    wrong
        .assert_redirect_back_with_errors(&["code"])
        .assert_invalid_messages(&[("code", "The code is invalid or has expired.")]);

    let code = FakeWorkos::current()
        .await
        .last_verification_code(GRACE)
        .unwrap();
    let signed_in = app
        .post("/workos/email/verify")
        .header("x-inertia", "true")
        .with_cookies_from(&wrong)
        .form([("code", code.as_str())])
        .await;
    signed_in.assert_status(302).assert_redirect_to("/");
    signed_in.assert_authenticated_as(&user("user_grace", GRACE));
}

// ---------------------------------------------------------------------------------------------
// Wrong codes, expiry, and the step guard.
// ---------------------------------------------------------------------------------------------

#[laravel::test(app = create)]
async fn the_third_wrong_code_ends_the_sign_in(app: Application) {
    let fake = FakeWorkos::current().await;
    let mut cookies = app
        .post("/workos/email/verify")
        .from("/sign-in/verify")
        .with_session(grace_verifying().await.session())
        .form([("code", "000001")])
        .await;
    cookies.assert_redirect_back_with_errors(&["code"]);
    assert_eq!(pending_of(&cookies)["failures"], 1);

    let second = app
        .post("/workos/email/verify")
        .from("/sign-in/verify")
        .with_cookies_from(&cookies)
        .form([("code", "000002")])
        .await;
    second.assert_redirect_back_with_errors(&["code"]);
    assert_eq!(pending_of(&second)["failures"], 2);
    cookies = second;

    let third = app
        .post("/workos/email/verify")
        .from("/sign-in/verify")
        .with_cookies_from(&cookies)
        .form([("code", "000003")])
        .await;
    third
        .assert_redirect_to("/sign-in")
        .assert_invalid_messages(&[("email", "Too many attempts. Please start again.")]);
    third.assert_session_missing(PENDING_KEY);

    // The right code now finds nothing to complete.
    let code = fake.last_verification_code(GRACE).unwrap();
    let late = app
        .post("/workos/email/verify")
        .with_cookies_from(&third)
        .form([("code", code.as_str())])
        .await;
    late.assert_redirect_to("/sign-in")
        .assert_invalid_messages(&[("email", "Your sign-in expired. Please start again.")]);
    late.assert_guest();
    // Three grants reached WorkOS, within its own limit of 3 wrong codes.
    assert_eq!(fake.count(Method::POST, AUTHENTICATE), 3);
}

#[laravel::test(app = create)]
async fn workos_ending_the_sign_in_forgets_it(app: Application) {
    let fake = FakeWorkos::current().await;
    for (code, message) in [
        (
            "one_time_code_too_many_attempts",
            "Too many attempts. Please start again.",
        ),
        (
            "invalid_pending_authentication_token",
            "Your sign-in expired. Please start again.",
        ),
    ] {
        fake.reply_once(
            Method::POST,
            AUTHENTICATE,
            400,
            json!({ "code": code, "message": "m" }),
        );
        let response = app
            .post("/workos/email/verify")
            .with_session(grace_verifying().await.session())
            .form([("code", "123456")])
            .await;
        response
            .assert_redirect_to("/sign-in")
            .assert_invalid_messages(&[("email", message)]);
        response.assert_session_missing(PENDING_KEY);
    }
}

#[laravel::test(app = create)]
async fn without_a_pending_sign_in_the_steps_send_back_to_login(app: Application) {
    for path in [
        "/workos/email/verify",
        "/workos/magic-code/verify",
        "/workos/email/verification-notification",
    ] {
        app.post(path)
            .form([("code", "123456")])
            .await
            .assert_redirect_to("/sign-in")
            .assert_invalid_messages(&[("email", "Your sign-in expired. Please start again.")]);
        app.post(path)
            .header("accept", "application/json")
            .json(json!({ "code": "123456" }))
            .await
            .assert_status(422)
            .assert_json_path(
                "errors.email.0",
                "Your sign-in expired. Please start again.",
            );
    }
    // An expired one too: it's forgotten on read.
    let expired = grace_verifying().await.expired();
    let response = app
        .post("/workos/email/verify")
        .with_session(expired.session())
        .form([("code", "123456")])
        .await;
    response.assert_redirect_to("/sign-in");
    response.assert_session_missing(PENDING_KEY);
}

#[laravel::test(app = create)]
async fn a_step_route_sends_another_step_to_its_page(app: Application) {
    let magic = PendingBuilder::new(Step::MagicCode, ADA);
    app.post("/workos/email/verify")
        .with_session(magic.session())
        .form([("code", "123456")])
        .await
        .assert_redirect_to("/sign-in");
    app.post("/workos/magic-code/verify")
        .with_session(grace_verifying().await.session())
        .form([("code", "123456")])
        .await
        .assert_redirect_to("/sign-in/verify");
    app.post("/workos/email/verify")
        .header("accept", "application/json")
        .with_session(magic.session())
        .json(json!({ "code": "123456" }))
        .await
        .assert_status(409)
        .assert_json_path("next", "magic-code");
}

#[laravel::test(app = create)]
async fn a_code_is_required(app: Application) {
    app.post("/workos/email/verify")
        .from("/sign-in/verify")
        .with_session(grace_verifying().await.session())
        .form([("code", "")])
        .await
        .assert_redirect_back_with_errors(&["code"]);
    assert_eq!(
        FakeWorkos::current()
            .await
            .count(Method::POST, AUTHENTICATE),
        0
    );
}

#[laravel::test(app = create)]
async fn signed_in_users_are_sent_home(app: Application) {
    let fake = FakeWorkos::current().await;
    let sent = app.post("/workos/magic-code").form([("email", ADA)]).await;
    let code = fake.last_magic_code(ADA).unwrap();
    let signed_in = app
        .post("/workos/magic-code/verify")
        .with_cookies_from(&sent)
        .form([("code", code.as_str())])
        .await;
    signed_in.assert_authenticated_as(&user("user_ada", ADA));
    // `RedirectIfAuthenticated` (Fortify's `guest`).
    app.post("/workos/magic-code")
        .with_cookies_from(&signed_in)
        .form([("email", ADA)])
        .await
        .assert_redirect_to("/");
}

// ---------------------------------------------------------------------------------------------
// The resend.
// ---------------------------------------------------------------------------------------------

#[laravel::test(app = create)]
async fn a_resend_mails_a_new_code_and_restarts_the_fifteen_minutes(app: Application) {
    let fake = FakeWorkos::current().await;
    // Fourteen minutes in, two wrong codes already.
    let created_at = unix_now() - 14 * 60;
    let mut pending = grace_verifying().await.created_at(created_at);
    pending = pending.clone();
    let session = {
        let mut session = pending.session();
        session[PENDING_KEY]["failures"] = json!(2);
        session
    };
    let old_code = fake.last_verification_code(GRACE).unwrap();
    fake.next_code("654321");

    let resent = app
        .post("/workos/email/verification-notification")
        .from("/sign-in/verify")
        .with_session(session)
        .await;
    resent
        .assert_redirect_to("/sign-in/verify")
        .assert_session_has("status", "verification-link-sent");
    // The user comes from the verification record: the continuation had none.
    fake.assert_called(
        Method::GET,
        "/user_management/email_verification/email_verification_fake_1",
    );
    fake.assert_called(
        Method::POST,
        "/user_management/users/user_grace/email_verification/send",
    );
    let state = pending_of(&resent);
    assert_eq!(state["user_id"], "user_grace");
    assert_eq!(state["failures"], 0);
    let restarted = state["created_at"].as_u64().unwrap();
    assert!(restarted >= unix_now() - 5, "{restarted}");
    assert!(restarted + PENDING_TTL.as_secs() > created_at + PENDING_TTL.as_secs() + 13 * 60);

    // The old code is gone; the new one signs in with the same pending token.
    assert_ne!(old_code, "654321");
    let signed_in = app
        .post("/workos/email/verify")
        .with_cookies_from(&resent)
        .form([("code", "654321")])
        .await;
    signed_in.assert_redirect_to("/");
    signed_in.assert_authenticated_as(&user("user_grace", GRACE));
}

#[laravel::test(app = create)]
async fn resends_are_throttled_to_one_a_minute(app: Application) {
    let fake = FakeWorkos::current().await;
    let first = app
        .post("/workos/email/verification-notification")
        .header("accept", "application/json")
        .with_session(grace_verifying().await.session())
        .await;
    first.assert_status(202);
    let second = app
        .post("/workos/email/verification-notification")
        .from("/sign-in/verify")
        .with_cookies_from(&first)
        .await;
    second
        .assert_redirect_back_with_errors(&["code"])
        .assert_invalid_messages(&[("code", "Too many login attempts. Please try again in")]);
    assert_eq!(
        fake.count(
            Method::POST,
            "/user_management/users/user_grace/email_verification/send"
        ),
        1
    );

    app.travel(std::time::Duration::from_secs(61));
    app.post("/workos/email/verification-notification")
        .from("/sign-in/verify")
        .with_cookies_from(&second)
        .await
        .assert_redirect_back_without_errors();
}

// ---------------------------------------------------------------------------------------------
// Magic codes.
// ---------------------------------------------------------------------------------------------

#[laravel::test(app = create_default)]
async fn magic_codes_are_off_by_default(app: Application) {
    app.post("/workos/magic-code")
        .form([("email", ADA)])
        .await
        .assert_status(404);
    app.post("/workos/magic-code/verify")
        .form([("code", "123456")])
        .await
        .assert_status(404);
    // The verification step is always there: any grant can need it.
    app.post("/workos/email/verify")
        .form([("code", "123456")])
        .await
        .assert_redirect_to("/sign-in");
}

#[laravel::test(app = create)]
async fn an_unknown_email_answers_sent_like_a_known_one(app: Application) {
    let events = laravel::event::fake();
    let fake = FakeWorkos::current().await;

    let known = app.post("/workos/magic-code").form([("email", ADA)]).await;
    // WorkOS refuses the unknown one (with sign-up off, say)...
    fake.reply_once(
        Method::POST,
        MAGIC_AUTH,
        404,
        json!({ "code": "entity_not_found", "message": "User not found." }),
    );
    let unknown = app
        .post("/workos/magic-code")
        .form([("email", "nobody@example.net")])
        .await;
    assert_eq!(fake.count(Method::POST, MAGIC_AUTH), 2);
    assert!(fake.last_magic_code("nobody@example.net").is_none());
    // ...and the answers are the same.
    for response in [&known, &unknown] {
        response
            .assert_redirect_to("/sign-in")
            .assert_session_has("status", "We sent a code to your email.");
        assert_eq!(pending_of(response)["step"], "magic-code");
    }
    assert!(events.dispatched::<MagicCodeCreated>().is_empty());

    // A code for it is just a wrong code, not "these credentials do not match".
    app.post("/workos/magic-code/verify")
        .from("/sign-in")
        .with_cookies_from(&unknown)
        .form([("code", "123456")])
        .await
        .assert_redirect_back_with_errors(&["code"])
        .assert_invalid_messages(&[("code", "The code is invalid or has expired.")]);

    // JSON too.
    let json = app
        .post("/workos/magic-code")
        .header("accept", "application/json")
        .json(json!({ "email": "someone@example.net" }))
        .await;
    json.assert_ok();
    assert_eq!(json.json()["next"], "magic-code");
}

/// With sign-up allowed (the live run), WorkOS creates the user as it sends the code, and the
/// code signs the new user up, verified.
#[laravel::test(app = create)]
async fn an_unknown_email_signs_up_while_workos_allows_it(app: Application) {
    let events = laravel::event::fake();
    let fake = FakeWorkos::current().await;
    let sent = app
        .post("/workos/magic-code")
        .form([("email", "newcomer@example.net")])
        .await;
    sent.assert_redirect_to("/sign-in");
    let code = fake
        .last_magic_code("newcomer@example.net")
        .expect("a code");
    let signed_in = app
        .post("/workos/magic-code/verify")
        .from("/sign-in")
        .with_cookies_from(&sent)
        .form([("code", code.as_str())])
        .await;
    signed_in.assert_redirect_to("/");
    signed_in.assert_authenticated();
    assert_eq!(events.dispatched::<UserRegistered>().len(), 1);
}

#[laravel::test(app = create)]
async fn magic_codes_are_throttled_per_email_and_by_workos(app: Application) {
    let fake = FakeWorkos::current().await;
    app.post("/workos/magic-code")
        .form([("email", ADA)])
        .await
        .assert_redirect_to("/sign-in");
    app.post("/workos/magic-code")
        .from("/sign-in")
        .form([("email", ADA)])
        .await
        .assert_redirect_back_with_errors(&["email"])
        .assert_invalid_messages(&[("email", "Too many login attempts.")]);
    assert_eq!(fake.count(Method::POST, MAGIC_AUTH), 1);

    // WorkOS's own limit (3 a minute per email; `Retry-After` is in its headers).
    fake.reply_once(
        Method::POST,
        MAGIC_AUTH,
        429,
        json!({ "code": "too_many_requests", "message": "Rate limit exceeded." }),
    );
    app.post("/workos/magic-code")
        .from("/sign-in")
        .form([("email", GRACE)])
        .await
        .assert_redirect_back_with_errors(&["email"]);

    // An outage is still an outage.
    fake.reply_once(Method::POST, MAGIC_AUTH, 503, json!({ "message": "down" }));
    app.post("/workos/magic-code")
        .with_ip([203, 0, 113, 9])
        .form([("email", "other@example.net")])
        .await
        .assert_status(502);
}

#[laravel::test(app = create)]
async fn the_magic_email_must_be_an_email(app: Application) {
    app.post("/workos/magic-code")
        .from("/sign-in")
        .form([("email", "not-an-email")])
        .await
        .assert_redirect_back_with_errors(&["email"]);
    assert_eq!(
        FakeWorkos::current().await.count(Method::POST, MAGIC_AUTH),
        0
    );
}

#[laravel::test(app = create)]
async fn the_magic_step_counts_wrong_codes_too(app: Application) {
    let mut response = app.post("/workos/magic-code").form([("email", ADA)]).await;
    for _ in 0..2 {
        response = app
            .post("/workos/magic-code/verify")
            .from("/sign-in")
            .with_cookies_from(&response)
            .form([("code", "000000")])
            .await;
        response.assert_redirect_back_with_errors(&["code"]);
    }
    app.post("/workos/magic-code/verify")
        .with_cookies_from(&response)
        .form([("code", "000000")])
        .await
        .assert_redirect_to("/sign-in")
        .assert_invalid_messages(&[("email", "Too many attempts. Please start again.")])
        .assert_session_missing(PENDING_KEY);
}

#[laravel::test(app = create_app_emails)]
async fn app_sent_emails_get_the_magic_code_as_an_event(app: Application) {
    let events = laravel::event::fake();
    FakeWorkos::current().await.next_code("424242");
    app.post("/workos/magic-code")
        .form([("email", ADA)])
        .await
        .assert_redirect_to("/sign-in");
    let created = events.dispatched::<MagicCodeCreated>();
    assert_eq!(created.len(), 1);
    assert_eq!(created[0].email, ADA);
    assert_eq!(created[0].code, "424242");
    assert_eq!(created[0].workos_id, "user_ada");
    assert!(!format!("{:?}", created[0]).contains("424242"));
}

#[laravel::test(app = create)]
async fn the_invitation_token_is_ignored_unless_invitations_are_on(app: Application) {
    let fake = FakeWorkos::current().await;
    let sent = app
        .post("/workos/magic-code")
        .form([("email", ADA), ("invitation_token", "inv_tok")])
        .await;
    let body = fake
        .requests()
        .into_iter()
        .rfind(|r| r.path == MAGIC_AUTH)
        .unwrap()
        .body
        .unwrap();
    assert!(body.get("invitation_token").is_none_or(Value::is_null));
    assert!(pending_of(&sent)["invitation_token"].is_null());
}
