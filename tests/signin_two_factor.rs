//! C6: TOTP at sign-in. `POST {prefix}/two-factor-challenge` and `signin::two_factor` answer
//! `mfa_challenge` (step `two-factor`, the challenge created by the first code) and
//! `mfa_enrollment` (step `two-factor-enrol`, the factor and its QR code created by the first read
//! of the page's props), against `FakeWorkos`, for plain forms, Inertia and JSON.
#![cfg(all(feature = "testing", feature = "signin"))]

use http::Method;
use laravel::Application;
use laravel::auth::Authenticate;
use laravel::config::Env;
use laravel::foundation::ApplicationBuilder;
use laravel::http::{Json, Request, Response};
use laravel::testing::{MakesHttpRequests, TestRequest, TestResponse};
use laravel_workos::signin::{self, InvitationAccepted, PENDING_KEY, PendingSignIn, Props, Step};
use laravel_workos::store::{MemoryStore, WorkosUser};
use laravel_workos::testing::{Continue, FakeWorkos, PendingBuilder, TestWorkos, profile};
use laravel_workos::{Member, WithWorkos};
use serde_json::{Value, json};

const CLIENT: &str = "client_test";
const AUTHENTICATE: &str = "/user_management/authenticate";
const TOTP_GRANT: &str = "urn:workos:oauth:grant-type:mfa-totp";
const ADA: &str = "ada@example.net";
const MULTI: &str = "multi@example.net";
const PAGE: &str = "/sign-in/two-factor";
const CODE: &str = "123456";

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

/// An app's own invite handler: signs in with a password, landing back on its page.
async fn accept_invite(request: Request) -> laravel::Result<Response> {
    let outcome = signin::password(request, ADA, "secret")
        .return_to("/invites/1")
        .await?;
    Ok(outcome.into_response())
}

/// An app's own code form on `signin::two_factor`.
async fn my_code(request: Request) -> laravel::Result<String> {
    match signin::two_factor(request, "000000").await {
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
            ("APP_NAME", "Acme App"),
            ("WORKOS_CLIENT_ID", CLIENT),
            ("WORKOS_API_KEY", "sk_test_123"),
            ("WORKOS_REDIRECT_URL", "http://localhost/workos/callback"),
            ("WORKOS_SIGNIN_LOGIN_PAGE", "/sign-in"),
            ("WORKOS_SIGNIN_TWO_FACTOR_PAGE", PAGE),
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
                r.post("/invites/1/accept", accept_invite);
                r.post("/my/code", my_code);
            });
        });
    TestWorkos::install(builder, &fake)
}

fn create() -> Application {
    builder(&[]).create()
}

fn create_with_invitations() -> Application {
    builder(&[("WORKOS_SIGNIN_INVITATIONS", "true")]).create()
}

/// A same-origin form post.
fn post(app: &Application, uri: &str) -> TestRequest {
    app.post(uri).header("sec-fetch-site", "same-origin")
}

/// Password sign-in for `email`, which WorkOS answers with `answer`: the response at the step.
async fn at_step(app: &Application, email: &str, answer: Continue) -> TestResponse {
    FakeWorkos::current().await.next_password_grant(answer);
    let response = post(app, "/workos/login")
        .form([("email", email), ("password", "secret")])
        .await;
    response.assert_redirect_to(PAGE);
    response
}

fn code(app: &Application, at: &TestResponse, code: &str) -> TestRequest {
    post(app, "/workos/two-factor-challenge")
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

/// The TOTP grants WorkOS received.
fn totp_grants(fake: &FakeWorkos) -> Vec<Value> {
    fake.requests()
        .into_iter()
        .filter(|r| r.method == Method::POST && r.path == AUTHENTICATE)
        .filter_map(|r| r.body)
        .filter(|body| body["grant_type"] == TOTP_GRANT)
        .collect()
}

fn challenges(fake: &FakeWorkos) -> usize {
    fake.requests()
        .iter()
        .filter(|r| r.method == Method::POST && r.path.ends_with("/challenge"))
        .count()
}

fn enrolments(fake: &FakeWorkos, user: &str) -> Vec<Value> {
    let path = format!("/user_management/users/{user}/auth_factors");
    fake.requests()
        .into_iter()
        .filter(|r| r.method == Method::POST && r.path == path)
        .map(|r| r.body.unwrap_or_default())
        .collect()
}

// ---------------------------------------------------------------------------------------------
// The acceptance paths: challenge and enrolment round trips; a reload creates nothing new.
// ---------------------------------------------------------------------------------------------

#[laravel::test(app = create)]
async fn a_challenge_round_trip_creates_one_challenge_however_often_the_page_loads(
    app: Application,
) {
    let fake = FakeWorkos::current().await;
    let at = at_step(&app, ADA, Continue::TwoFactor).await;

    // The page, twice: the step and its factor, and nothing asked of WorkOS.
    for _ in 0..2 {
        app.get(PAGE)
            .with_cookies_from(&at)
            .await
            .assert_ok()
            .assert_json_path("step", "two-factor")
            .assert_json_path("email", ADA)
            .assert_json_path(
                "factors",
                json!([{ "id": "auth_factor_fake", "type": "totp" }]),
            )
            .assert_json_path("totp", Value::Null);
    }
    assert_eq!(
        challenges(&fake),
        0,
        "reading the page creates no challenge"
    );

    // A wrong code creates the challenge, and keeps it.
    let wrong = code(&app, &at, "000000").await;
    wrong.assert_redirect_back_with_errors(&["code"]);
    wrong.assert_invalid_messages(&[("code", "The code is invalid or has expired.")]);
    let pending = pending_of(&wrong);
    assert_eq!(pending["failures"], 1);
    let challenge = pending["challenge_id"].as_str().unwrap().to_owned();
    assert!(challenge.starts_with("auth_challenge_fake_"), "{challenge}");
    fake.assert_called(Method::POST, "/auth/factors/auth_factor_fake/challenge");

    // A reload, then the right code: the same challenge, and signed in.
    app.get(PAGE).with_cookies_from(&wrong).await.assert_ok();
    let right = code(&app, &wrong, CODE)
        .header("user-agent", "TestBrowser/1.0")
        .await;
    right.assert_redirect_to("/");
    right.assert_authenticated();
    right.assert_session_missing(PENDING_KEY);

    assert_eq!(challenges(&fake), 1, "one challenge for the whole sign-in");
    let grants = totp_grants(&fake);
    assert_eq!(grants.len(), 2);
    for grant in &grants {
        assert_eq!(grant["authentication_challenge_id"], challenge.as_str());
        assert!(
            grant["pending_authentication_token"]
                .as_str()
                .unwrap()
                .starts_with("pending_fake_")
        );
    }
    assert_eq!(grants[1]["code"], CODE);
    assert_eq!(grants[1]["user_agent"], "TestBrowser/1.0");
    assert!(grants[1]["ip_address"].is_string());

    app.get("/dashboard")
        .with_cookies_from(&right)
        .await
        .assert_ok();
}

#[laravel::test(app = create)]
async fn an_enrolment_round_trip_shows_one_qr_code_and_answers_its_challenge(app: Application) {
    let fake = FakeWorkos::current().await;
    let at = at_step(&app, ADA, Continue::TwoFactorEnrol).await;

    // The first read enrols the factor; a reload shows the same QR code.
    let first = app.get(PAGE).with_cookies_from(&at).await;
    first
        .assert_ok()
        .assert_json_path("step", "two-factor-enrol");
    let totp = first.json()["totp"].clone();
    assert!(
        totp["qr_code"]
            .as_str()
            .unwrap()
            .starts_with("data:image/png;base64,")
    );
    assert_eq!(totp["secret"], "JBSWY3DPEHPK3PXP");
    assert!(
        totp["uri"]
            .as_str()
            .unwrap()
            .starts_with("otpauth://totp/Acme App:ada@example.net?secret=")
    );
    let reload = app.get(PAGE).with_cookies_from(&first).await;
    reload.assert_ok().assert_json_path("totp", totp.clone());

    let enrolled = enrolments(&fake, "user_ada");
    assert_eq!(enrolled.len(), 1, "a reload enrols nothing new");
    assert_eq!(
        enrolled[0],
        json!({ "type": "totp", "totp_issuer": "Acme App", "totp_user": ADA })
    );
    assert_eq!(fake.totp_factors("user_ada").len(), 1);
    let pending = pending_of(&reload);
    assert_eq!(
        pending["factors"][0]["id"],
        fake.totp_factors("user_ada")[0].as_str()
    );
    let challenge = pending["challenge_id"].as_str().unwrap().to_owned();

    // The code answers the challenge the enrolment returned: no `challenge_factor`.
    let right = code(&app, &reload, CODE).await;
    right.assert_redirect_to("/");
    right.assert_authenticated();
    assert_eq!(challenges(&fake), 0);
    let grants = totp_grants(&fake);
    assert_eq!(grants.len(), 1);
    assert_eq!(grants[0]["authentication_challenge_id"], challenge.as_str());
}

#[laravel::test(app = create)]
async fn an_enrolment_nobody_read_is_created_by_the_first_code(app: Application) {
    let fake = FakeWorkos::current().await;
    let at = at_step(&app, ADA, Continue::TwoFactorEnrol).await;
    let wrong = code(&app, &at, "000000").await;
    wrong.assert_redirect_back_with_errors(&["code"]);
    assert!(pending_of(&wrong)["enrolment"].is_object());

    // The page now shows the enrolment the code created.
    let page = app.get(PAGE).with_cookies_from(&wrong).await;
    page.assert_ok();
    assert!(page.json()["totp"]["qr_code"].is_string());
    code(&app, &page, CODE).await.assert_redirect_to("/");
    assert_eq!(enrolments(&fake, "user_ada").len(), 1);
    assert_eq!(challenges(&fake), 0);
}

// ---------------------------------------------------------------------------------------------
// JSON and Inertia.
// ---------------------------------------------------------------------------------------------

#[laravel::test(app = create)]
async fn the_json_answers(app: Application) {
    let fake = FakeWorkos::current().await;
    fake.next_password_grant(Continue::TwoFactorEnrol);
    let at = post(&app, "/workos/login")
        .json(json!({ "email": ADA, "password": "secret" }))
        .await;
    // The continuation's own answer carries the QR code: created for its props.
    at.assert_ok()
        .assert_json_path("next", "two-factor-enrol")
        .assert_json_path("step", "two-factor-enrol");
    assert!(at.json()["totp"]["secret"].is_string());
    assert_eq!(enrolments(&fake, "user_ada").len(), 1);
    assert!(!at.text().contains("pending_fake_"), "no token in JSON");

    let wrong = post(&app, "/workos/two-factor-challenge")
        .with_cookies_from(&at)
        .json(json!({ "code": "000000" }))
        .await;
    wrong.assert_status(422).assert_json_path(
        "errors.code",
        json!(["The code is invalid or has expired."]),
    );

    let right = post(&app, "/workos/two-factor-challenge")
        .with_cookies_from(&wrong)
        .json(json!({ "code": CODE }))
        .await;
    right
        .assert_ok()
        .assert_json_path("next", Value::Null)
        .assert_json_path("redirect", "/");
    right.assert_authenticated();
    assert_eq!(enrolments(&fake, "user_ada").len(), 1);
}

#[laravel::test(app = create)]
async fn inertia_gets_redirects_and_flashed_errors(app: Application) {
    let at = at_step(&app, ADA, Continue::TwoFactor).await;
    let wrong = code(&app, &at, "000000").header("x-inertia", "true").await;
    wrong
        .assert_redirect_to(PAGE)
        .assert_invalid_messages(&[("code", "The code is invalid or has expired.")]);
    code(&app, &wrong, CODE)
        .header("x-inertia", "true")
        .await
        .assert_redirect_to("/");
}

// ---------------------------------------------------------------------------------------------
// The wrong-code limit, the throttle, and the step guard.
// ---------------------------------------------------------------------------------------------

#[laravel::test(app = create)]
async fn the_third_wrong_code_ends_the_sign_in(app: Application) {
    let fake = FakeWorkos::current().await;
    let mut cookies = at_step(&app, ADA, Continue::TwoFactor).await;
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

    // The right code now finds nothing to complete.
    let late = code(&app, &third, CODE).await;
    late.assert_redirect_to("/sign-in")
        .assert_invalid_messages(&[("email", "Your sign-in expired. Please start again.")]);
    late.assert_guest();
    assert_eq!(totp_grants(&fake).len(), 3, "within WorkOS's own 3");
}

#[laravel::test(app = create)]
async fn workos_locking_the_sign_in_forgets_it(app: Application) {
    let fake = FakeWorkos::current().await;
    let at = at_step(&app, ADA, Continue::TwoFactor).await;
    fake.reply_once(
        Method::POST,
        AUTHENTICATE,
        400,
        json!({ "code": "one_time_code_too_many_attempts", "message": "Too many attempts." }),
    );
    let locked = code(&app, &at, CODE).await;
    locked
        .assert_redirect_to("/sign-in")
        .assert_invalid_messages(&[("email", "Too many attempts. Please start again.")]);
    locked.assert_session_missing(PENDING_KEY);
}

/// A challenge lasts 10 minutes, the pending sign-in 15 (live run): an expired enrolment
/// challenge gets a new `challenge_factor` on the enrolled factor, and the same code signs in.
#[laravel::test(app = create)]
async fn an_enrolment_answered_after_its_challenge_expired_still_signs_in(app: Application) {
    let fake = FakeWorkos::current().await;
    let at = at_step(&app, ADA, Continue::TwoFactorEnrol).await;
    let page = app.get(PAGE).with_cookies_from(&at).await;
    let first = pending_of(&page)["challenge_id"].clone();
    fake.expire_totp_challenges();

    let right = code(&app, &page, CODE).await;
    right.assert_redirect_to("/");
    right.assert_authenticated();
    assert_eq!(
        challenges(&fake),
        1,
        "one new challenge, on the enrolled factor"
    );
    let grants = totp_grants(&fake);
    assert_eq!(grants.len(), 2);
    assert_eq!(grants[0]["authentication_challenge_id"], first);
    assert_ne!(grants[1]["authentication_challenge_id"], first);
    assert_eq!(grants[1]["code"], CODE);
}

/// The same on `mfa_challenge`; a wrong code on the new challenge is a wrong code, and the next
/// try reuses that challenge.
#[laravel::test(app = create)]
async fn an_expired_challenge_is_replaced_once_and_kept(app: Application) {
    let fake = FakeWorkos::current().await;
    let at = at_step(&app, ADA, Continue::TwoFactor).await;
    let wrong = code(&app, &at, "000000").await;
    wrong.assert_redirect_back_with_errors(&["code"]);
    fake.expire_totp_challenges();

    let still_wrong = code(&app, &wrong, "000001").await;
    still_wrong
        .assert_redirect_back_with_errors(&["code"])
        .assert_invalid_messages(&[("code", "The code is invalid or has expired.")]);
    assert_eq!(challenges(&fake), 2, "the expired one was replaced");
    assert_eq!(pending_of(&still_wrong)["failures"], 2);

    let right = code(&app, &still_wrong, CODE).await;
    right.assert_redirect_to("/");
    assert_eq!(challenges(&fake), 2, "the new challenge was kept");
}

#[laravel::test(app = create)]
async fn an_outage_keeps_the_challenge_for_the_next_try(app: Application) {
    let fake = FakeWorkos::current().await;
    let at = at_step(&app, ADA, Continue::TwoFactor).await;
    fake.reply_once(
        Method::POST,
        AUTHENTICATE,
        503,
        json!({ "message": "Service Unavailable" }),
    );
    let down = code(&app, &at, CODE).await;
    assert!(down.status().is_server_error(), "{}", down.status());
    code(&app, &down, CODE).await.assert_redirect_to("/");
    assert_eq!(challenges(&fake), 1, "the outage cost no second challenge");
}

#[laravel::test(app = create)]
async fn codes_are_throttled_to_five_a_minute_per_email(app: Application) {
    // Each try starts from a fresh pending sign-in WorkOS no longer knows.
    let session = PendingBuilder::new(Step::TwoFactor, "Ada@Example.net")
        .factor("auth_factor_fake")
        .session();
    for _ in 0..5 {
        post(&app, "/workos/two-factor-challenge")
            .with_session(session.clone())
            .form([("code", CODE)])
            .await
            .assert_invalid_messages(&[("email", "Your sign-in expired. Please start again.")]);
    }
    post(&app, "/workos/two-factor-challenge")
        .from(PAGE)
        .with_session(session)
        .form([("code", CODE)])
        .await
        .assert_redirect_back_with_errors(&["code"])
        .assert_invalid_messages(&[("code", "Too many login attempts. Please try again in")]);
}

#[laravel::test(app = create)]
async fn without_a_pending_sign_in_or_on_another_step(app: Application) {
    post(&app, "/workos/two-factor-challenge")
        .form([("code", CODE)])
        .await
        .assert_redirect_to("/sign-in")
        .assert_invalid_messages(&[("email", "Your sign-in expired. Please start again.")]);

    let expired = PendingBuilder::new(Step::TwoFactor, ADA)
        .factor("auth_factor_fake")
        .expired()
        .session();
    post(&app, "/workos/two-factor-challenge")
        .with_session(expired)
        .form([("code", CODE)])
        .await
        .assert_redirect_to("/sign-in");

    let organization = PendingBuilder::new(Step::Organization, ADA)
        .organization("org_a", "Acme")
        .session();
    post(&app, "/workos/two-factor-challenge")
        .with_session(organization.clone())
        .form([("code", CODE)])
        .await
        .assert_redirect_to("/sign-in");
    post(&app, "/workos/two-factor-challenge")
        .with_session(organization)
        .json(json!({ "code": CODE }))
        .await
        .assert_status(409)
        .assert_json_path("next", "organization");
}

#[laravel::test(app = create)]
async fn a_code_is_required(app: Application) {
    let at = at_step(&app, ADA, Continue::TwoFactor).await;
    post(&app, "/workos/two-factor-challenge")
        .from(PAGE)
        .with_cookies_from(&at)
        .form([("code", "")])
        .await
        .assert_redirect_back_with_errors(&["code"]);
}

#[laravel::test(app = create)]
async fn signed_in_users_are_sent_home(app: Application) {
    let at = at_step(&app, ADA, Continue::TwoFactor).await;
    let signed_in = code(&app, &at, CODE).await;
    signed_in.assert_authenticated();
    // `RedirectIfAuthenticated`'s home.
    code(&app, &signed_in, CODE).await.assert_redirect_to("/");
    assert_eq!(totp_grants(&FakeWorkos::current().await).len(), 1);
}

// ---------------------------------------------------------------------------------------------
// After the code, and from the app's own handlers.
// ---------------------------------------------------------------------------------------------

#[laravel::test(app = create)]
async fn a_user_in_several_organizations_picks_one_after_the_code(app: Application) {
    let at = at_step(&app, MULTI, Continue::TwoFactor).await;
    let picked = code(&app, &at, CODE).await;
    picked.assert_redirect_to("/sign-in");
    picked.assert_guest();
    assert_eq!(pending_of(&picked)["step"], "organization");

    let signed_in = post(&app, "/workos/organization")
        .with_cookies_from(&picked)
        .form([("organization_id", "org_b")])
        .await;
    signed_in.assert_redirect_to("/");
    app.get("/whoami")
        .with_cookies_from(&signed_in)
        .await
        .assert_see("multi@example.net org_b");
}

#[laravel::test(app = create)]
async fn a_library_sign_in_lands_on_its_return_to_after_the_code(app: Application) {
    FakeWorkos::current()
        .await
        .next_password_grant(Continue::TwoFactor);
    let at = post(&app, "/invites/1/accept").await;
    at.assert_redirect_to(PAGE);
    code(&app, &at, CODE).await.assert_redirect_to("/invites/1");
}

#[laravel::test(app = create)]
async fn the_library_call_reports_a_wrong_code(app: Application) {
    let at = at_step(&app, ADA, Continue::TwoFactor).await;
    let response = post(&app, "/my/code").with_cookies_from(&at).await;
    response.assert_see("the code is invalid or has expired; start again: false");
    assert_eq!(pending_of(&response)["failures"], 1);

    // Nothing pending: the call says start again.
    post(&app, "/my/code")
        .await
        .assert_see("the pending sign-in expired; start again: true");
}

// Left uncovered by C4 (added in C8): an invitation accepted at a grant that stops at the TOTP
// step fires `InvitationAccepted` once the code finishes the sign-in, not before.
#[laravel::test(app = create_with_invitations)]
async fn an_invitation_that_stops_at_the_totp_step_is_accepted_after_the_code(app: Application) {
    let events = laravel::event::fake();
    let fake = FakeWorkos::current().await;
    let token = fake.invite_to(ADA, "org_acme", "member");
    fake.next_password_grant(Continue::TwoFactor);

    let at = post(&app, "/workos/login")
        .form([
            ("email", ADA),
            ("password", "secret"),
            ("invitation_token", token.as_str()),
        ])
        .await;
    at.assert_redirect_to(PAGE);
    at.assert_guest();
    assert_eq!(pending_of(&at)["invitation"]["id"], "invitation_fake_1");
    assert!(events.dispatched::<InvitationAccepted>().is_empty());

    let signed_in = code(&app, &at, CODE).await;
    signed_in.assert_redirect_to("/");
    let accepted = events.dispatched::<InvitationAccepted>();
    assert_eq!(
        accepted.len(),
        1,
        "after the code that finished the sign-in"
    );
    assert_eq!(accepted[0].invitation_id, "invitation_fake_1");
    assert_eq!(accepted[0].organization_id.as_deref(), Some("org_acme"));
    assert_eq!(accepted[0].workos_id, "user_ada");
    app.get("/whoami")
        .with_cookies_from(&signed_in)
        .await
        .assert_see("ada@example.net org_acme");
}

#[test]
fn the_enrolment_secret_is_never_in_debug_output() {
    let pending = PendingBuilder::new(Step::TwoFactorEnrol, ADA).totp(
        "data:image/png;base64,QRSECRET",
        "JBSWSECRET",
        "otpauth://totp/x?secret=JBSWSECRET",
    );
    let debug = format!("{pending:?}");
    assert!(!debug.contains("SECRET"), "{debug}");
}
