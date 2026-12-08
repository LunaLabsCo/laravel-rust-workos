//! C1: the `signin` core through a real app: the `PendingSignIn` extractor, its 10-minute expiry,
//! the `signin::props` contract (snapshot), and `SignInError` answering like a failed validation.
#![cfg(all(feature = "testing", feature = "signin"))]

use laravel::Application;
use laravel::config::Env;
use laravel::foundation::ApplicationBuilder;
use laravel::http::{Json, Request};
use laravel::testing::MakesHttpRequests;
use laravel_workos::WithWorkos;
use laravel_workos::signin::{self, PENDING_KEY, PendingSignIn, Props, SignInError, Step};
use laravel_workos::store::MemoryStore;
use laravel_workos::testing::{FakeWorkos, PendingBuilder, TestWorkos};
use serde_json::{Value, json};

const CLIENT: &str = "client_test";

/// The app's one sign-in page: its props as JSON.
async fn login_page(
    pending: Option<PendingSignIn>,
    request: Request,
) -> laravel::Result<Json<Props>> {
    Ok(Json(signin::props(&request, pending.as_ref()).await?))
}

/// A step page that needs a pending sign-in.
async fn two_factor_page(pending: PendingSignIn) -> String {
    format!("{} {}", pending.step(), pending.email())
}

/// A handler whose sign-in call failed.
async fn failing() -> laravel::Result<&'static str> {
    Err(SignInError::InvalidCredentials.into())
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
    let builder = Application::configure()
        .replace_env(env)
        .with_workos::<MemoryStore>()
        .with_routing(|routing, _| {
            routing.web(|r| {
                r.get("/login", login_page);
                r.get("/two-factor", two_factor_page);
                r.post("/fail", failing);
            });
        });
    TestWorkos::install(builder, &FakeWorkos::new(CLIENT))
}

fn create() -> Application {
    builder(&[]).create()
}

fn create_with_everything_on() -> Application {
    builder(&[
        ("WORKOS_SIGNIN_REGISTER", "true"),
        ("WORKOS_SIGNIN_MAGIC_CODE", "true"),
        ("WORKOS_SIGNIN_PROVIDERS", "authkit,GoogleOAuth"),
        ("WORKOS_SIGNIN_SSO", "true"),
        ("WORKOS_SIGNIN_LOGIN_PAGE", "/entrar"),
    ])
    .create()
}

#[laravel::test(app = create)]
async fn without_a_pending_sign_in_the_props_have_no_step(app: Application) {
    app.get("/login").await.assert_ok().assert_json(json!({
        "step": null,
        "email": null,
        "expires_at": null,
        "factors": [],
        "organizations": [],
        "totp": null,
        "methods": {
            "password": true,
            "magic_code": false,
            "register": false,
            "reset_password": true,
            "providers": ["authkit"],
            "sso": false,
        },
        "auth_methods": null,
    }));
}

/// The props contract, snapshot: every field, for a TOTP enrolment.
#[laravel::test(app = create_with_everything_on)]
async fn the_props_contract(app: Application) {
    let created_at = unix_now();
    let pending = PendingBuilder::new(Step::TwoFactorEnrol, "ada@example.com")
        .token("pending_secret_token")
        .user("user_01")
        .totp(
            "data:image/png;base64,QR",
            "JBSWY3DPEHPK3PXP",
            "otpauth://totp/App:ada@example.com?secret=JBSWY3DPEHPK3PXP",
        )
        .created_at(created_at);
    let response = app.get("/login").with_session(pending.session()).await;
    response.assert_ok();
    let mut props = response.json();
    // Fifteen minutes after it was created; the rest is fixed.
    assert_eq!(props["expires_at"].take(), json!(created_at + 900));
    assert_eq!(
        props,
        json!({
            "step": "two-factor-enrol",
            "email": "ada@example.com",
            "expires_at": null,
            "factors": [],
            "organizations": [],
            "totp": {
                "qr_code": "data:image/png;base64,QR",
                "secret": "JBSWY3DPEHPK3PXP",
                "uri": "otpauth://totp/App:ada@example.com?secret=JBSWY3DPEHPK3PXP",
            },
            "methods": {
                "password": true,
                "magic_code": true,
                "register": true,
                "reset_password": true,
                "providers": ["authkit", "GoogleOAuth"],
                "sso": true,
            },
            "auth_methods": null,
        })
    );
    assert!(
        !response.text().contains("pending_secret_token"),
        "the pending token never reaches the page"
    );
}

#[laravel::test(app = create)]
async fn factors_and_organizations_reach_the_props(app: Application) {
    let session = PendingBuilder::new(Step::Organization, "ada@example.com")
        .organization("org_a", "Acme")
        .organization("org_b", "Beta")
        .session();
    app.get("/login")
        .with_session(session)
        .await
        .assert_json_path("step", "organization")
        .assert_json_path(
            "organizations",
            json!([{ "id": "org_a", "name": "Acme" }, { "id": "org_b", "name": "Beta" }]),
        );
    let session = PendingBuilder::new(Step::TwoFactor, "ada@example.com")
        .factor("auth_factor_1")
        .session();
    app.get("/login")
        .with_session(session)
        .await
        .assert_json_path("step", "two-factor")
        .assert_json_path(
            "factors",
            json!([{ "id": "auth_factor_1", "type": "totp" }]),
        )
        .assert_json_path("totp", Value::Null);
}

#[laravel::test(app = create)]
async fn an_expired_pending_sign_in_is_gone_and_forgotten(app: Application) {
    let session = PendingBuilder::new(Step::VerifyEmail, "ada@example.com")
        .expired()
        .session();
    let response = app.get("/login").with_session(session).await;
    response.assert_ok().assert_json_path("step", Value::Null);
    response.assert_session_missing(PENDING_KEY);
}

#[laravel::test(app = create)]
async fn a_step_page_reads_the_pending_sign_in(app: Application) {
    let session = PendingBuilder::new(Step::TwoFactor, "ada@example.com").session();
    app.get("/two-factor")
        .with_session(session)
        .await
        .assert_ok()
        .assert_see("two-factor ada@example.com");
}

#[laravel::test(app = create)]
async fn a_step_page_without_a_pending_sign_in_redirects_to_the_login_page(app: Application) {
    app.get("/two-factor").await.assert_redirect_to("/login");
}

#[laravel::test(app = create_with_everything_on)]
async fn the_login_page_redirect_follows_the_config(app: Application) {
    app.get("/two-factor").await.assert_redirect_to("/entrar");
}

#[laravel::test(app = create)]
async fn a_sign_in_error_answers_json_like_a_failed_validation(app: Application) {
    app.post("/fail")
        .header("accept", "application/json")
        .await
        .assert_status(422)
        .assert_json(json!({
            "message": "These credentials do not match our records.",
            "errors": { "email": ["These credentials do not match our records."] },
        }));
}

#[laravel::test(app = create)]
async fn a_sign_in_error_redirects_a_form_back_with_errors(app: Application) {
    let response = app
        .post("/fail")
        .header("referer", "http://localhost/login")
        .header("sec-fetch-site", "same-origin")
        .form([("email", "ada@example.com"), ("password", "secret")])
        .await;
    response.assert_redirect_back_with_errors(&["email"]);
}

fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
}
