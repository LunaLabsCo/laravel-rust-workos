//! C7: the `GET /login` allow-list (OAuth and SSO buttons), the callback's continuations,
//! organization selection, and the `sso_required` / auth-methods answers, against `FakeWorkos`.
#![cfg(all(feature = "testing", feature = "signin"))]

use std::collections::HashMap;

use http::Method;
use laravel::Application;
use laravel::config::Env;
use laravel::foundation::ApplicationBuilder;
use laravel::http::{Json, Request};
use laravel::testing::{MakesHttpRequests, TestRequest, TestResponse};
use laravel_workos::session::LOGIN_STATE_KEY;
use laravel_workos::signin::{self, PENDING_KEY, PendingSignIn, Props, Step};
use laravel_workos::store::{MemoryStore, WorkosUser};
use laravel_workos::testing::{self, Continue, FakeWorkos, PendingBuilder, TestWorkos, profile};
use laravel_workos::{Member, WithWorkos};
use serde_json::{Value, json};

const CLIENT: &str = "client_test";
const AUTHORIZE: &str = "https://api.workos.com/user_management/authorize";
const AUTHENTICATE: &str = "/user_management/authenticate";
const SELECTION_GRANT: &str = "urn:workos:oauth:grant-type:organization-selection";

/// The app's one sign-in page: its props as JSON.
async fn login_page(
    pending: Option<PendingSignIn>,
    request: Request,
) -> laravel::Result<Json<Props>> {
    Ok(Json(signin::props(&request, pending.as_ref()).await?))
}

async fn whoami(member: Member<WorkosUser>) -> String {
    format!(
        "{} {}",
        member.email,
        member.organization().unwrap_or("no organization")
    )
}

async fn page() -> &'static str {
    "page"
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
        ]
        .iter()
        .chain(vars)
        .map(|(key, value)| ((*key).to_owned(), (*value).to_owned()))
        .collect(),
    );
    let fake = FakeWorkos::new(CLIENT)
        .user(profile("user_01", "taylor@example.net"))
        .user(profile("user_multi", "ada@example.net"))
        .organizations("user_multi", [("org_a", "Acme"), ("org_b", "Beta")])
        .user(profile("user_one_org", "bo@example.net"))
        .organizations("user_one_org", [("org_only", "Only")]);
    let builder = Application::configure()
        .replace_env(env)
        .with_workos::<MemoryStore>()
        .with_routing(|routing, _| {
            routing.web(|r| {
                r.get("/login", login_page);
                r.get("/whoami", whoami);
                r.get("/projects", page);
            });
        });
    TestWorkos::install(builder, &fake)
}

/// Defaults, plus Google allowed and the step pages of a bigger app.
fn create() -> Application {
    builder(&[
        ("WORKOS_SIGNIN_PROVIDERS", "authkit,GoogleOAuth"),
        ("WORKOS_SIGNIN_VERIFY_EMAIL_PAGE", "/verify-email"),
        ("WORKOS_SIGNIN_TWO_FACTOR_PAGE", "/two-factor"),
        ("WORKOS_SIGNIN_ORGANIZATION_PAGE", "/organization"),
    ])
    .create()
}

/// Every `signin` default: `authkit` only, no direct SSO, one login page.
fn create_with_defaults() -> Application {
    builder(&[]).create()
}

fn create_with_sso() -> Application {
    builder(&[("WORKOS_SIGNIN_SSO", "true")]).create()
}

/// No hosted AuthKit: only the app's buttons.
fn create_without_authkit() -> Application {
    builder(&[
        ("WORKOS_SIGNIN_PROVIDERS", "GoogleOAuth"),
        ("WORKOS_SIGNIN_SSO", "true"),
    ])
    .create()
}

fn create_without_authkit_or_sso() -> Application {
    builder(&[("WORKOS_SIGNIN_PROVIDERS", "GoogleOAuth")]).create()
}

fn create_without_signin_routes() -> Application {
    builder(&[("WORKOS_SIGNIN_ROUTES", "false")]).create()
}

/// The query of a redirect to WorkOS's authorization endpoint.
#[track_caller]
fn authorize_query(response: &TestResponse) -> HashMap<String, String> {
    let location = response
        .header("location")
        .or_else(|| response.header("x-inertia-location"))
        .expect("a redirect");
    assert!(location.starts_with(AUTHORIZE), "{location}");
    url::Url::parse(location)
        .expect("an absolute URL")
        .query_pairs()
        .into_owned()
        .collect()
}

/// Comes back from WorkOS to the callback as user `code`, with the login's cookies.
async fn callback(app: &Application, login: &TestResponse, code: &str) -> TestResponse {
    let state = authorize_query(login)["state"].clone();
    app.get(format!("/workos/callback?code={code}&state={state}"))
        .with_cookies_from(login)
        .await
}

/// `POST /workos/organization` as a same-origin browser form.
fn select(app: &Application, organization_id: &str) -> TestRequest {
    app.post("/workos/organization")
        .header("sec-fetch-site", "same-origin")
        .header("referer", "http://localhost/organization")
        .form([("organization_id", organization_id)])
}

/// The selection grants the fake received.
fn selections(fake: &FakeWorkos) -> Vec<Value> {
    fake.requests()
        .into_iter()
        .filter(|request| request.method == Method::POST && request.path == AUTHENTICATE)
        .filter_map(|request| request.body)
        .filter(|body| body["grant_type"] == SELECTION_GRANT)
        .collect()
}

/// Signs `user_multi` in through AuthKit up to the organization step.
async fn at_the_organization_step(app: &Application) -> TestResponse {
    let response = testing::sign_in(app, "user_multi").await;
    response.assert_redirect_to("/organization");
    response
}

// --- The acceptance of C7 -------------------------------------------------------------------

/// A Google button → WorkOS → the callback, where WorkOS wants the email verified first: the
/// callback starts the `verify-email` step instead of failing.
#[laravel::test(app = create)]
async fn the_google_button_comes_back_to_the_verify_email_step(app: Application) {
    let fake = FakeWorkos::current().await;
    let projects = app.get("/projects").await;

    let login = app
        .get("/workos/login?provider=GoogleOAuth&login_hint=taylor%40example.net")
        .with_cookies_from(&projects)
        .await;
    login.assert_status(302);
    let query = authorize_query(&login);
    assert_eq!(query["provider"], "GoogleOAuth");
    assert_eq!(query["login_hint"], "taylor@example.net");
    assert!(!query.contains_key("connection_id"));
    assert!(!query.contains_key("organization_id"));

    fake.next_code_exchange(Continue::VerifyEmail);
    let response = callback(&app, &login, "user_01").await;

    response.assert_redirect_to("/verify-email");
    response.assert_guest();
    response.assert_session_where::<Value>(PENDING_KEY, |pending| {
        pending["step"] == "verify-email"
            && pending["email"] == "taylor@example.net"
            && pending["email_verification_id"]
                .as_str()
                .is_some_and(|id| id.starts_with("email_verification_"))
            && pending["token"]
                .as_str()
                .is_some_and(|token| token.starts_with("pending_fake_"))
            // Once verified, the sign-in lands where the login started.
            && pending["return_to"]
                .as_str()
                .is_some_and(|url| url.ends_with("/projects"))
    });
    // The step's page reads it.
    app.get("/login")
        .with_cookies_from(&response)
        .await
        .assert_ok()
        .assert_json_path("step", "verify-email")
        .assert_json_path("email", "taylor@example.net");

    // The code WorkOS emailed (C3's step) finishes the sign-in where the login started.
    let code = fake
        .last_verification_code("taylor@example.net")
        .expect("a verification code");
    let verified = app
        .post("/workos/email/verify")
        .header("sec-fetch-site", "same-origin")
        .form([("code", code.as_str())])
        .with_cookies_from(&response)
        .await;
    verified.assert_redirect_to("http://localhost/projects");
    verified.assert_authenticated();
    verified.assert_session_missing(PENDING_KEY);
}

/// A link that names a connection the app didn't offer is a `404`, and starts no login.
#[laravel::test(app = create_with_defaults)]
async fn a_crafted_connection_id_is_a_404(app: Application) {
    let response = app.get("/workos/login?connection_id=conn_crafted").await;
    response.assert_status(404);
    response.assert_session_missing(LOGIN_STATE_KEY);
    // Nor a provider off the allow-list, nor an organization's direct SSO.
    app.get("/workos/login?provider=GitHubOAuth")
        .await
        .assert_status(404);
    app.get("/workos/login?provider=GoogleOAuth")
        .await
        .assert_status(404);
}

// --- The GET /login allow-list --------------------------------------------------------------

#[laravel::test(app = create_with_defaults)]
async fn the_defaults_keep_the_hosted_login_as_it_was(app: Application) {
    let query = authorize_query(
        &app.get("/workos/login?organization_id=org_01&screen_hint=sign-up")
            .await,
    );
    assert_eq!(query["provider"], "authkit");
    assert_eq!(query["organization_id"], "org_01");
    assert_eq!(query["screen_hint"], "sign-up");
    // An empty `provider` is no provider.
    let query = authorize_query(&app.get("/workos/login?provider=").await);
    assert_eq!(query["provider"], "authkit");
    let query = authorize_query(&app.get("/workos/login?provider=authkit").await);
    assert_eq!(query["provider"], "authkit");
}

#[laravel::test(app = create_with_sso)]
async fn with_sso_on_a_connection_goes_to_workos_alone(app: Application) {
    let response = app
        .get("/workos/login?connection_id=conn_1&login_hint=ada%40example.net")
        .await;
    response.assert_session_present(LOGIN_STATE_KEY);
    let query = authorize_query(&response);
    assert_eq!(query["connection_id"], "conn_1");
    assert_eq!(query["login_hint"], "ada@example.net");
    assert!(!query.contains_key("provider"));
    assert!(!query.contains_key("organization_id"));
}

#[laravel::test(app = create)]
async fn a_provider_wins_over_the_other_selectors(app: Application) {
    let query = authorize_query(
        &app.get("/workos/login?provider=GoogleOAuth&connection_id=conn_1&organization_id=org_1")
            .await,
    );
    assert_eq!(query["provider"], "GoogleOAuth");
    assert!(!query.contains_key("connection_id"));
    assert!(!query.contains_key("organization_id"));
}

#[laravel::test(app = create_without_authkit)]
async fn without_authkit_only_the_buttons_and_direct_sso_remain(app: Application) {
    app.get("/workos/login").await.assert_status(404);
    app.get("/workos/login?provider=authkit")
        .await
        .assert_status(404);
    let query = authorize_query(&app.get("/workos/login?organization_id=org_1").await);
    assert_eq!(query["organization_id"], "org_1");
    assert!(!query.contains_key("provider"));
    let query = authorize_query(&app.get("/workos/login?provider=GoogleOAuth").await);
    assert_eq!(query["provider"], "GoogleOAuth");
}

#[laravel::test(app = create_without_authkit_or_sso)]
async fn without_authkit_or_sso_an_organization_is_a_404(app: Application) {
    app.get("/workos/login?organization_id=org_1")
        .await
        .assert_status(404);
}

#[laravel::test(app = create)]
async fn an_inertia_button_gets_a_409_location(app: Application) {
    let response = app
        .get("/workos/login?provider=GoogleOAuth")
        .header("x-inertia", "true")
        .await;
    response.assert_status(409);
    assert_eq!(authorize_query(&response)["provider"], "GoogleOAuth");
}

// --- Organization selection -----------------------------------------------------------------

#[laravel::test(app = create)]
async fn a_member_of_several_organizations_picks_one(app: Application) {
    let fake = FakeWorkos::current().await;
    let projects = app.get("/projects").await;
    let at_step = testing::sign_in(&app, "user_multi").from(&projects).await;
    at_step.assert_redirect_to("/organization");
    at_step.assert_guest();
    app.get("/login")
        .with_cookies_from(&at_step)
        .await
        .assert_json_path("step", "organization")
        .assert_json_path("email", "ada@example.net")
        .assert_json_path(
            "organizations",
            json!([{ "id": "org_a", "name": "Acme" }, { "id": "org_b", "name": "Beta" }]),
        );

    let response = select(&app, "org_b")
        .header("user-agent", "TestBrowser/1.0")
        .with_cookies_from(&at_step)
        .await;

    // Where the AuthKit login started.
    response.assert_redirect_to("http://localhost/projects");
    response.assert_authenticated();
    response.assert_session_missing(PENDING_KEY);
    app.get("/whoami")
        .with_cookies_from(&response)
        .await
        .assert_see("ada@example.net org_b");
    let grants = selections(&fake);
    assert_eq!(grants.len(), 1);
    assert_eq!(grants[0]["organization_id"], "org_b");
    assert_eq!(grants[0]["user_agent"], "TestBrowser/1.0");
    assert!(grants[0]["ip_address"].is_string());
    assert!(
        grants[0]["pending_authentication_token"]
            .as_str()
            .is_some_and(|t| t.starts_with("pending_fake_"))
    );
}

#[laravel::test(app = create)]
async fn a_member_of_one_organization_signs_straight_in_to_it(app: Application) {
    let response = testing::sign_in(&app, "user_one_org").await;
    response.assert_redirect_to("/");
    response.assert_authenticated();
    app.get("/whoami")
        .with_cookies_from(&response)
        .await
        .assert_see("bo@example.net org_only");
}

#[laravel::test(app = create)]
async fn a_selection_answers_json_with_where_to_go(app: Application) {
    let at_step = at_the_organization_step(&app).await;
    app.post("/workos/organization")
        .header("accept", "application/json")
        .json(json!({ "organization_id": "org_a" }))
        .with_cookies_from(&at_step)
        .await
        .assert_ok()
        .assert_json(json!({ "next": null, "redirect": "/" }));
}

#[laravel::test(app = create)]
async fn an_inertia_selection_is_redirected_like_a_form(app: Application) {
    let at_step = at_the_organization_step(&app).await;
    select(&app, "org_a")
        .header("x-inertia", "true")
        .with_cookies_from(&at_step)
        .await
        .assert_redirect_to("/")
        .assert_authenticated();
}

#[laravel::test(app = create)]
async fn an_organization_the_sign_in_did_not_offer_is_a_field_error(app: Application) {
    let fake = FakeWorkos::current().await;
    let session = PendingBuilder::new(Step::Organization, "ada@example.net")
        .organization("org_a", "Acme")
        .session();

    let response = select(&app, "org_other")
        .with_session(session.clone())
        .await;
    response.assert_redirect_back_with_errors(&["organization_id"]);
    response
        .assert_invalid_messages(&[("organization_id", "The selected organization is invalid.")]);
    // The pending sign-in stays for another try.
    response.assert_session_present(PENDING_KEY);

    app.post("/workos/organization")
        .header("accept", "application/json")
        .json(json!({ "organization_id": "org_other" }))
        .with_session(session.clone())
        .await
        .assert_status(422)
        .assert_json_path(
            "errors.organization_id",
            json!(["The selected organization is invalid."]),
        );

    app.post("/workos/organization")
        .header("accept", "application/json")
        .json(json!({}))
        .with_session(session)
        .await
        .assert_status(422)
        .assert_invalid(&["organization_id"]);
    assert!(selections(&fake).is_empty(), "WorkOS isn't asked");
}

#[laravel::test(app = create)]
async fn without_a_pending_sign_in_a_selection_goes_back_to_the_login_page(app: Application) {
    let response = select(&app, "org_a").await;
    response.assert_redirect_to("/login");
    response.assert_invalid_messages(&[("email", "Your sign-in expired. Please start again.")]);

    let expired = PendingBuilder::new(Step::Organization, "ada@example.net")
        .organization("org_a", "Acme")
        .expired()
        .session();
    select(&app, "org_a")
        .with_session(expired)
        .await
        .assert_redirect_to("/login");

    app.post("/workos/organization")
        .header("accept", "application/json")
        .json(json!({ "organization_id": "org_a" }))
        .await
        .assert_status(422)
        .assert_json_path(
            "errors.email",
            json!(["Your sign-in expired. Please start again."]),
        );
}

#[laravel::test(app = create)]
async fn another_pending_step_sends_the_visitor_to_its_page(app: Application) {
    let session = PendingBuilder::new(Step::TwoFactor, "ada@example.net").session();
    select(&app, "org_a")
        .with_session(session.clone())
        .await
        .assert_redirect_to("/two-factor");
    app.post("/workos/organization")
        .header("accept", "application/json")
        .json(json!({ "organization_id": "org_a" }))
        .with_session(session)
        .await
        .assert_status(409)
        .assert_json_path("next", "two-factor");
}

#[laravel::test(app = create)]
async fn a_pending_token_workos_no_longer_knows_starts_over(app: Application) {
    let session = PendingBuilder::new(Step::Organization, "ada@example.net")
        .token("pending_unknown")
        .organization("org_a", "Acme")
        .session();
    let response = select(&app, "org_a").with_session(session).await;
    response.assert_redirect_to("/login");
    response.assert_invalid_messages(&[("email", "Your sign-in expired. Please start again.")]);
    response.assert_session_missing(PENDING_KEY);
}

#[laravel::test(app = create)]
async fn an_organization_mfa_policy_continues_to_the_two_factor_step(app: Application) {
    let fake = FakeWorkos::current().await;
    let projects = app.get("/projects").await;
    let at_step = testing::sign_in(&app, "user_multi").from(&projects).await;

    fake.next_organization_selection(Continue::TwoFactor);
    let response = select(&app, "org_a").with_cookies_from(&at_step).await;

    response.assert_redirect_to("/two-factor");
    response.assert_guest();
    response.assert_session_where::<Value>(PENDING_KEY, |pending| {
        pending["step"] == "two-factor"
            && pending["email"] == "ada@example.net"
            && pending["factors"] == json!([{ "id": "auth_factor_fake", "type": "totp" }])
            && pending["return_to"]
                .as_str()
                .is_some_and(|url| url.ends_with("/projects"))
    });
}

#[laravel::test(app = create)]
async fn a_continuation_answers_json_with_the_next_step(app: Application) {
    let fake = FakeWorkos::current().await;
    let at_step = at_the_organization_step(&app).await;
    fake.next_organization_selection(Continue::TwoFactor);
    let response = app
        .post("/workos/organization")
        .header("accept", "application/json")
        .json(json!({ "organization_id": "org_a" }))
        .with_cookies_from(&at_step)
        .await;
    response
        .assert_ok()
        .assert_json_path("next", "two-factor")
        .assert_json_path("step", "two-factor")
        .assert_json_path("email", "ada@example.net");
    assert!(
        !response.text().contains("pending_fake_"),
        "no token in JSON"
    );
}

// --- sso_required and organization_authentication_methods_required --------------------------

/// The organization's SSO policy, after selection: a login through the connection WorkOS named,
/// even with direct SSO links off (the ID comes from WorkOS, not the visitor).
#[laravel::test(app = create)]
async fn sso_required_restarts_the_login_through_the_named_connection(app: Application) {
    let fake = FakeWorkos::current().await;
    let projects = app.get("/projects").await;
    let at_step = testing::sign_in(&app, "user_multi").from(&projects).await;

    fake.next_organization_selection(Continue::SsoRequired(vec![
        "conn_sso".into(),
        "conn_other".into(),
    ]));
    let response = select(&app, "org_a").with_cookies_from(&at_step).await;

    response.assert_status(302);
    let query = authorize_query(&response);
    assert_eq!(query["connection_id"], "conn_sso");
    assert_eq!(query["login_hint"], "ada@example.net");
    assert!(!query.contains_key("provider"));
    response.assert_session_missing(PENDING_KEY);
    response.assert_session_where::<Value>(LOGIN_STATE_KEY, |login| {
        login["state"] == query["state"].as_str()
            && login["previous_url"]
                .as_str()
                .is_some_and(|url| url.ends_with("/projects"))
    });

    // WorkOS then comes back to the callback, which signs the user in.
    let signed_in = callback(&app, &response, "user_01").await;
    signed_in.assert_redirect_to("http://localhost/projects");
    signed_in.assert_authenticated();
}

#[laravel::test(app = create)]
async fn sso_required_gets_inertia_and_json_their_own_answers(app: Application) {
    let fake = FakeWorkos::current().await;
    let at_step = at_the_organization_step(&app).await;
    fake.next_organization_selection(Continue::SsoRequired(vec!["conn_sso".into()]));
    let inertia = select(&app, "org_a")
        .header("x-inertia", "true")
        .with_cookies_from(&at_step)
        .await;
    inertia.assert_status(409);
    assert_eq!(authorize_query(&inertia)["connection_id"], "conn_sso");

    let at_step = at_the_organization_step(&app).await;
    fake.next_organization_selection(Continue::SsoRequired(vec!["conn_sso".into()]));
    let json = app
        .post("/workos/organization")
        .header("accept", "application/json")
        .json(json!({ "organization_id": "org_a" }))
        .with_cookies_from(&at_step)
        .await;
    json.assert_ok().assert_json_path("next", "sso");
    let redirect = json.json()["redirect"].as_str().unwrap().to_owned();
    assert!(redirect.starts_with(AUTHORIZE), "{redirect}");
    assert!(redirect.contains("connection_id=conn_sso"), "{redirect}");
}

#[laravel::test(app = create)]
async fn auth_methods_required_goes_to_the_login_page_with_the_allowed_methods(app: Application) {
    let fake = FakeWorkos::current().await;
    let at_step = at_the_organization_step(&app).await;
    fake.next_organization_selection(Continue::AuthMethods(vec![
        ("password".into(), false),
        ("google_oauth".into(), true),
    ]));

    let response = select(&app, "org_a").with_cookies_from(&at_step).await;

    response.assert_redirect_to("/login");
    response.assert_invalid_messages(&[(
        "email",
        "Your organization requires a different sign-in method.",
    )]);
    response.assert_session_missing(PENDING_KEY);
    // The flash survives to the login page's props.
    app.get("/login")
        .with_cookies_from(&response)
        .await
        .assert_json_path("step", Value::Null)
        .assert_json_path(
            "auth_methods",
            json!({ "google_oauth": true, "password": false }),
        );
}

#[laravel::test(app = create)]
async fn auth_methods_required_answers_json_with_the_methods(app: Application) {
    let fake = FakeWorkos::current().await;
    let at_step = at_the_organization_step(&app).await;
    fake.next_organization_selection(Continue::AuthMethods(vec![("magic_auth".into(), true)]));
    app.post("/workos/organization")
        .header("accept", "application/json")
        .json(json!({ "organization_id": "org_a" }))
        .with_cookies_from(&at_step)
        .await
        .assert_status(422)
        .assert_json_path("next", "methods")
        .assert_json_path("auth_methods", json!({ "magic_auth": true }))
        .assert_json_path(
            "errors.email",
            json!(["Your organization requires a different sign-in method."]),
        );
}

/// A Google sign-in for an email whose domain signs in through SSO.
#[laravel::test(app = create)]
async fn the_callback_follows_sso_required_to_the_connection(app: Application) {
    let fake = FakeWorkos::current().await;
    let login = app.get("/workos/login?provider=GoogleOAuth").await;
    fake.next_code_exchange(Continue::SsoRequired(vec!["conn_sso".into()]));

    let response = callback(&app, &login, "user_01").await;

    let query = authorize_query(&response);
    assert_eq!(query["connection_id"], "conn_sso");
    assert_eq!(query["login_hint"], "taylor@example.net");
    response.assert_session_present(LOGIN_STATE_KEY);
    response.assert_guest();
}

#[laravel::test(app = create)]
async fn the_callback_sends_auth_methods_required_to_the_login_page(app: Application) {
    let fake = FakeWorkos::current().await;
    let login = app.get("/workos/login?provider=GoogleOAuth").await;
    fake.next_code_exchange(Continue::AuthMethods(vec![("password".into(), true)]));

    let response = callback(&app, &login, "user_01").await;

    response.assert_redirect_to("/login");
    response.assert_invalid_messages(&[(
        "email",
        "Your organization requires a different sign-in method.",
    )]);
    app.get("/login")
        .with_cookies_from(&response)
        .await
        .assert_json_path("auth_methods", json!({ "password": true }));
}

#[laravel::test(app = create)]
async fn other_callback_errors_keep_their_status(app: Application) {
    let fake = FakeWorkos::current().await;
    let login = app.get("/workos/login?provider=GoogleOAuth").await;
    fake.next_code_exchange(Continue::PendingExpired);
    callback(&app, &login, "user_01").await.assert_status(400);
}

#[laravel::test(app = create)]
async fn a_finished_callback_forgets_a_half_done_sign_in(app: Application) {
    let half_done = app
        .get("/projects")
        .with_session(PendingBuilder::new(Step::VerifyEmail, "ada@example.net").session())
        .await;
    half_done.assert_session_present(PENDING_KEY);
    let response = testing::sign_in(&app, "user_01").from(&half_done).await;
    response.assert_authenticated();
    response.assert_session_missing(PENDING_KEY);
}

// --- Route switches -------------------------------------------------------------------------

#[laravel::test(app = create)]
async fn a_signed_in_user_is_sent_home(app: Application) {
    let signed_in = testing::sign_in(&app, "user_01").await;
    signed_in.assert_authenticated();
    select(&app, "org_a")
        .with_cookies_from(&signed_in)
        .await
        .assert_redirect_to("http://localhost/");
}

#[laravel::test(app = create_without_signin_routes)]
async fn signin_routes_off_registers_no_selection_route(app: Application) {
    let status = select(&app, "org_a").await.status();
    assert!(status == 404 || status == 405, "{status}");
    // The hosted login still works.
    app.get("/workos/login").await.assert_status(302);
}
