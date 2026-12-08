//! C4: sign-up (`POST {prefix}/register`, `signin::register`), WorkOS invitations (on sign-up,
//! password sign-in, magic codes and `GET {prefix}/login`), `InvitationAccepted`, and a store's
//! `Refused` (a field error on the sign-in routes, `403` on the callback, the WorkOS session
//! revoked either way). Answers are checked for a plain form, an Inertia visit and JSON.
#![cfg(all(feature = "testing", feature = "signin"))]

use http::Method;
use laravel::Application;
use laravel::config::Env;
use laravel::container::Container;
use laravel::foundation::ApplicationBuilder;
use laravel::http::{Request, Response};
use laravel::testing::{MakesHttpRequests, TestRequest, TestResponse};
use serde_json::{Value, json};

use laravel_workos::events::{SignedIn, UserRegistered};
use laravel_workos::session::{SESSION_KEY, TokenSet};
use laravel_workos::signin::{self, InvitationAccepted, PENDING_KEY, SignInError};
use laravel_workos::store::{MemoryStore, Profile, Synced, UserStore, WorkosUser};
use laravel_workos::testing::{FakeWorkos, TestWorkos, profile, sign_in};
use laravel_workos::{Member, Refused, WithWorkos};

const CLIENT: &str = "client_test";
const USERS: &str = "/user_management/users";
const AUTHENTICATE: &str = "/user_management/authenticate";
const TAKEN: &str = "The email has already been taken.";
const INVITATION_INVALID: &str = "This invitation is invalid or has expired.";
const INVITATION_EMAIL: &str = "The email must be the one the invitation was sent to.";
const NEWCOMER: &str = "newcomer@example.net";
const INVITEE: &str = "invitee@example.net";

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

async fn whoami(member: Member<WorkosUser>) -> String {
    format!(
        "{} {} {} {}",
        member.email,
        member.name.as_deref().unwrap_or("no name"),
        member.organization().unwrap_or("no organization"),
        member.role().unwrap_or("no role"),
    )
}

/// An invite-only app's accept page: its signed link proved the address, so it vouches for it.
async fn accept_my_invite(request: Request) -> laravel::Result<Response> {
    Ok(
        signin::register(request, "Vouched@Example.net", "a long passphrase")
            .first_name("Vera")
            .email_verified()
            .return_to("/invites/1")
            .await?
            .into_response(),
    )
}

/// The app's invite page, prefilled from WorkOS's invitation.
async fn invite_page(request: Request) -> laravel::Result<String> {
    let query = request.uri().query().unwrap_or_default().to_owned();
    let token = url::form_urlencoded::parse(query.as_bytes())
        .find(|(key, _)| key == "invitation_token")
        .map(|(_, value)| value.into_owned())
        .unwrap_or_default();
    Ok(match signin::invitation(&token).await {
        Ok(invitation) => format!(
            "{} {}",
            invitation.email,
            invitation.organization_id.as_deref().unwrap_or("-")
        ),
        Err(SignInError::InvalidInvitation) => "invalid".to_owned(),
        Err(other) => format!("{other:?}"),
    })
}

fn fake() -> FakeWorkos {
    FakeWorkos::new(CLIENT).user_with_password(profile("user_ada", "ada@example.net"), "secret")
}

fn builder(vars: &[(&str, &str)], fake: &FakeWorkos) -> ApplicationBuilder {
    let builder = Application::configure()
        .replace_env(env(vars))
        .with_workos::<MemoryStore>()
        .with_routing(|routing, _| {
            routing.web(|r| {
                r.get("/", page);
                r.get("/login", page);
                r.get("/whoami", whoami);
                r.get("/invite", invite_page);
                r.post("/invites/1/accept", accept_my_invite);
            });
        });
    TestWorkos::install(builder, fake)
}

const ON: &[(&str, &str)] = &[
    ("WORKOS_SIGNIN_REGISTER", "true"),
    ("WORKOS_SIGNIN_INVITATIONS", "true"),
    ("WORKOS_SIGNIN_MAGIC_CODE", "true"),
];

fn create() -> Application {
    builder(ON, &fake()).create()
}

fn create_with_defaults() -> Application {
    builder(&[], &fake()).create()
}

fn create_invitations_only() -> Application {
    builder(&[("WORKOS_SIGNIN_INVITATIONS", "true")], &fake()).create()
}

fn create_register_only() -> Application {
    builder(&[("WORKOS_SIGNIN_REGISTER", "true")], &fake()).create()
}

/// Invitation emails sent more than 10 minutes ago: accepting one no longer verifies the email.
fn create_with_stale_invitations() -> Application {
    builder(ON, &fake().stale_invitations()).create()
}

/// A same-origin form post.
fn post(app: &Application, uri: &str) -> TestRequest {
    app.post(uri)
        .header("sec-fetch-site", "same-origin")
        .header("referer", "http://localhost/register")
}

fn register(app: &Application, fields: &[(&str, &str)]) -> TestRequest {
    post(app, "/workos/register").form(fields.to_vec())
}

fn register_json(app: &Application, body: Value) -> TestRequest {
    post(app, "/workos/register").json(body)
}

fn new_user(email: &str, password: &str) -> Vec<(&'static str, String)> {
    vec![
        ("email", email.to_owned()),
        ("password", password.to_owned()),
        ("password_confirmation", password.to_owned()),
    ]
}

fn flashed_errors(response: &TestResponse) -> Value {
    response
        .session("errors")
        .map(|errors| errors["default"].clone())
        .unwrap_or_else(|| panic!("no flashed errors: {:?}", response.session("errors")))
}

fn bodies(fake: &FakeWorkos, method: Method, path: &str) -> Vec<Value> {
    fake.requests()
        .into_iter()
        .filter(|r| r.method == method && r.path == path)
        .map(|r| r.body.unwrap_or(Value::Null))
        .collect()
}

fn password_grants(fake: &FakeWorkos) -> Vec<Value> {
    bodies(fake, Method::POST, AUTHENTICATE)
        .into_iter()
        .filter(|body| body["grant_type"] == "password")
        .collect()
}

/// Every `PUT /user_management/users/{id}`: a password set on an existing user.
fn updates(fake: &FakeWorkos) -> usize {
    fake.requests()
        .iter()
        .filter(|r| r.method == Method::PUT && r.path.starts_with(USERS))
        .count()
}

// --- Off by default -----------------------------------------------------------------------------

#[laravel::test(app = create_with_defaults)]
async fn sign_up_is_off_by_default(app: Application) {
    let fields = new_user(NEWCOMER, "a long passphrase");
    post(&app, "/workos/register")
        .form(fields.clone())
        .await
        .assert_not_found();
    register_json(
        &app,
        json!({ "email": NEWCOMER, "password": "x", "password_confirmation": "x" }),
    )
    .await
    .assert_not_found();
    assert_eq!(FakeWorkos::current().await.requests().len(), 0);
}

#[laravel::test(app = create_invitations_only)]
async fn invitations_alone_allow_sign_up_with_a_token_only(app: Application) {
    // Without a token: as if sign-up didn't exist.
    post(&app, "/workos/register")
        .form(new_user(NEWCOMER, "a long passphrase"))
        .await
        .assert_not_found();

    let fake = FakeWorkos::current().await;
    let token = fake.invite(INVITEE);
    let mut fields = new_user(INVITEE, "a long passphrase");
    fields.push(("invitation_token", token.clone()));
    let response = post(&app, "/workos/register").form(fields).await;
    response.assert_redirect_to("/");
    response.assert_authenticated();
    assert!(fake.invitation_accepted(&token));
}

// --- Plain sign-up ------------------------------------------------------------------------------

#[laravel::test(app = create)]
async fn a_new_user_signs_up_then_verifies_their_email(app: Application) {
    let events = laravel::event::fake();
    let fake = FakeWorkos::current().await;
    let mut fields = new_user("NewComer@Example.net", "a long passphrase");
    fields.push(("first_name", "Nina".to_owned()));
    fields.push(("last_name", " ".to_owned()));

    // 1. Sign up: WorkOS always verifies emails, so the verify step comes first.
    let signed_up = post(&app, "/workos/register")
        .header("user-agent", "TestBrowser/1.0")
        .form(fields)
        .await;
    signed_up.assert_redirect_to("/login");
    signed_up.assert_guest();
    signed_up.assert_session_where::<Value>(PENDING_KEY, |pending| {
        pending["step"] == "verify-email" && pending["email"] == NEWCOMER
    });
    let created = bodies(&fake, Method::POST, USERS);
    assert_eq!(created.len(), 1);
    assert_eq!(created[0]["email"], NEWCOMER, "lowercased");
    assert_eq!(created[0]["password"], "a long passphrase");
    assert_eq!(created[0]["first_name"], "Nina");
    assert!(
        created[0].get("last_name").is_none(),
        "a blank name is left out"
    );
    assert!(
        created[0].get("email_verified").is_none(),
        "a visitor never creates a verified user"
    );
    assert_eq!(created[0]["user_agent"], "TestBrowser/1.0");
    assert!(created[0]["ip_address"].is_string());
    let grants = password_grants(&fake);
    assert_eq!(grants.len(), 1);
    assert_eq!(grants[0]["email"], NEWCOMER);
    assert!(
        grants[0]["radar_auth_attempt_id"]
            .as_str()
            .is_some_and(|id| id.starts_with("radar_auth_attempt_fake_")),
        "Radar's attempt goes from create_user to the grant: {}",
        grants[0]
    );
    assert!(grants[0]["invitation_token"].is_null());

    // 2. The emailed code signs the new user in.
    let code = fake.last_verification_code(NEWCOMER).unwrap();
    let signed_in = app
        .post("/workos/email/verify")
        .with_cookies_from(&signed_up)
        .form([("code", code.as_str())])
        .await;
    signed_in.assert_redirect_to("/");
    signed_in.assert_session_where::<TokenSet>(SESSION_KEY, |tokens| {
        tokens.refresh_token.expose().starts_with("refresh_fake_")
    });
    let registered = events.dispatched::<UserRegistered>();
    assert_eq!(registered.len(), 1);
    assert_eq!(registered[0].email, NEWCOMER);
    assert_eq!(events.dispatched::<SignedIn>().len(), 1);
    assert!(events.dispatched::<InvitationAccepted>().is_empty());
    app.get("/whoami")
        .with_cookies_from(&signed_in)
        .await
        .assert_ok()
        .assert_see(&format!("{NEWCOMER} Nina no organization no role"));
}

#[laravel::test(app = create)]
async fn json_gets_the_verify_step(app: Application) {
    let response = register_json(
        &app,
        json!({ "email": NEWCOMER, "password": "a long passphrase", "password_confirmation": "a long passphrase" }),
    )
    .await;
    response.assert_ok();
    let body = response.json();
    assert_eq!(body["next"], "verify-email");
    assert_eq!(body["email"], NEWCOMER);
    assert_eq!(body["methods"]["register"], true);
    assert!(!response.text().contains("pending_fake_"));
}

#[laravel::test(app = create)]
async fn a_posted_email_verified_is_ignored(app: Application) {
    let mut fields = new_user(NEWCOMER, "a long passphrase");
    fields.push(("email_verified", "1".to_owned()));
    register(&app, &[])
        .form(fields)
        .await
        .assert_redirect_to("/login");
    let fake = FakeWorkos::current().await;
    let created = bodies(&fake, Method::POST, USERS);
    assert!(created[0].get("email_verified").is_none(), "{}", created[0]);
}

// --- Errors -------------------------------------------------------------------------------------

#[laravel::test(app = create)]
async fn a_taken_email_is_a_field_error(app: Application) {
    let fake = FakeWorkos::current().await;
    let fields = new_user("ada@example.net", "a long passphrase");

    // A form goes back with the error; so does Inertia.
    let response = post(&app, "/workos/register").form(fields.clone()).await;
    response.assert_redirect_to("/register");
    assert_eq!(flashed_errors(&response), json!({ "email": [TAKEN] }));
    response.assert_guest();
    let inertia = post(&app, "/workos/register")
        .header("x-inertia", "true")
        .form(fields)
        .await;
    inertia.assert_status(302);
    assert_eq!(flashed_errors(&inertia), json!({ "email": [TAKEN] }));

    // JSON gets the 422.
    let response = register_json(
        &app,
        json!({ "email": "ada@example.net", "password": "a long passphrase", "password_confirmation": "a long passphrase" }),
    )
    .await;
    response.assert_unprocessable();
    assert_eq!(response.json()["errors"], json!({ "email": [TAKEN] }));

    assert!(password_grants(&fake).is_empty(), "no sign-in is tried");
    assert_eq!(updates(&fake), 0, "no existing user's password is touched");
}

#[laravel::test(app = create)]
async fn a_weak_password_gets_each_failed_rule(app: Application) {
    let rules = json!({ "password": [
        "The provided password does not meet the minimum length requirements. Please try a password with 10 or more characters.",
        "The provided password is not strong enough.",
    ] });
    let response = post(&app, "/workos/register")
        .form(new_user(NEWCOMER, "weak"))
        .await;
    assert_eq!(flashed_errors(&response), rules);
    let response = register_json(
        &app,
        json!({ "email": NEWCOMER, "password": "weak", "password_confirmation": "weak" }),
    )
    .await;
    response.assert_unprocessable();
    assert_eq!(response.json()["errors"], rules);
    assert!(password_grants(&FakeWorkos::current().await).is_empty());
}

#[laravel::test(app = create)]
async fn the_form_is_validated_before_workos_is_called(app: Application) {
    let response = register_json(
        &app,
        json!({ "email": "not-an-email", "password": "a long passphrase", "password_confirmation": "different" }),
    )
    .await;
    response.assert_unprocessable();
    let errors = &response.json()["errors"];
    assert!(
        errors["email"].is_array() && errors["password"].is_array(),
        "{errors}"
    );
    assert_eq!(FakeWorkos::current().await.requests().len(), 0);
}

#[laravel::test(app = create)]
async fn the_sixth_sign_up_a_minute_from_one_ip_is_throttled(app: Application) {
    for _ in 0..5 {
        post(&app, "/workos/register")
            .form(new_user("ada@example.net", "a long passphrase"))
            .await;
    }
    let response = post(&app, "/workos/register")
        .form(new_user(NEWCOMER, "a long passphrase"))
        .await;
    let errors = flashed_errors(&response);
    assert!(
        errors["email"][0]
            .as_str()
            .is_some_and(|m| m.starts_with("Too many login attempts.")),
        "{errors}"
    );
    assert_eq!(
        bodies(&FakeWorkos::current().await, Method::POST, USERS).len(),
        5,
        "the sixth never reached WorkOS"
    );
}

// --- Invitations --------------------------------------------------------------------------------

#[laravel::test(app = create)]
async fn an_invitation_signs_up_into_its_organization_with_its_role(app: Application) {
    let events = laravel::event::fake();
    let fake = FakeWorkos::current().await;
    let token = fake.invite_to(INVITEE, "org_acme", "admin");
    let mut fields = new_user("Invitee@Example.net", "a long passphrase");
    fields.push(("first_name", "Ivo".to_owned()));
    fields.push(("invitation_token", token.clone()));

    let response = post(&app, "/workos/register").form(fields).await;

    // Within 10 minutes of the invitation email, WorkOS skips the verify step.
    response.assert_redirect_to("/");
    response.assert_authenticated();
    assert!(fake.invitation_accepted(&token));
    // WorkOS created the user when it sent the invitation: the password is set on it, not on a
    // new user.
    assert!(bodies(&fake, Method::POST, USERS).is_empty());
    assert_eq!(updates(&fake), 1);
    assert_eq!(
        fake.password_of("user_invited_1").as_deref(),
        Some("a long passphrase")
    );
    let grants = password_grants(&fake);
    assert_eq!(grants[0]["invitation_token"], token.as_str());

    let accepted = events.dispatched::<InvitationAccepted>();
    assert_eq!(accepted.len(), 1);
    assert_eq!(accepted[0].invitation_id, "invitation_fake_1");
    assert_eq!(accepted[0].organization_id.as_deref(), Some("org_acme"));
    assert_eq!(accepted[0].workos_id, "user_invited_1");
    assert_eq!(accepted[0].user_id, json!("user_invited_1"));

    // The membership's role reaches `Member` through the token.
    app.get("/whoami")
        .with_cookies_from(&response)
        .await
        .assert_ok()
        .assert_see(&format!("{INVITEE} Ivo org_acme admin"));
}

#[laravel::test(app = create)]
async fn json_gets_201_when_the_sign_up_signs_in(app: Application) {
    let token = FakeWorkos::current().await.invite(INVITEE);
    let response = register_json(
        &app,
        json!({
            "email": INVITEE,
            "password": "a long passphrase",
            "password_confirmation": "a long passphrase",
            "invitation_token": token,
        }),
    )
    .await;
    response.assert_status(201);
    assert_eq!(response.json(), json!({ "next": null, "redirect": "/" }));
}

#[laravel::test(app = create)]
async fn an_invitation_never_sets_a_password_for_another_email(app: Application) {
    let fake = FakeWorkos::current().await;
    let token = fake.invite(INVITEE);
    let mut fields = new_user("someone@example.net", "a long passphrase");
    fields.push(("invitation_token", token.clone()));

    let response = post(&app, "/workos/register").form(fields).await;
    assert_eq!(
        flashed_errors(&response),
        json!({ "email": [INVITATION_EMAIL] })
    );
    assert_eq!(updates(&fake), 0);
    assert!(bodies(&fake, Method::POST, USERS).is_empty());
    assert!(password_grants(&fake).is_empty());
    assert!(!fake.invitation_accepted(&token));
}

#[laravel::test(app = create)]
async fn an_unknown_or_used_invitation_is_refused(app: Application) {
    let fake = FakeWorkos::current().await;
    let mut fields = new_user(INVITEE, "a long passphrase");
    fields.push(("invitation_token", "invitation_token_nope".to_owned()));
    let response = post(&app, "/workos/register").form(fields).await;
    assert_eq!(
        flashed_errors(&response),
        json!({ "email": [INVITATION_INVALID] })
    );

    let token = fake.invite(INVITEE);
    let mut fields = new_user(INVITEE, "a long passphrase");
    fields.push(("invitation_token", token));
    post(&app, "/workos/register")
        .form(fields.clone())
        .await
        .assert_authenticated();
    // The same link again, from another browser.
    let again = post(&app, "/workos/register").form(fields).await;
    assert_eq!(
        flashed_errors(&again),
        json!({ "email": [INVITATION_INVALID] })
    );
    assert_eq!(updates(&fake), 1, "only the first sign-up set the password");
}

#[laravel::test(app = create)]
async fn an_invited_email_with_an_account_signs_in_with_the_invitation(app: Application) {
    let events = laravel::event::fake();
    let fake = FakeWorkos::current().await;
    let token = fake.invite_to("ada@example.net", "org_acme", "member");

    // Sign-up never replaces a verified account's password.
    let mut fields = new_user("ada@example.net", "a long passphrase");
    fields.push(("invitation_token", token.clone()));
    let response = post(&app, "/workos/register").form(fields).await;
    assert_eq!(flashed_errors(&response), json!({ "email": [TAKEN] }));
    assert_eq!(updates(&fake), 0);
    assert_eq!(fake.password_of("user_ada").as_deref(), Some("secret"));

    // Ada signs in with her password and the invitation instead.
    let signed_in = post(&app, "/workos/login")
        .form([
            ("email", "ada@example.net"),
            ("password", "secret"),
            ("invitation_token", token.as_str()),
        ])
        .await;
    signed_in.assert_redirect_to("/");
    assert!(fake.invitation_accepted(&token));
    assert_eq!(events.dispatched::<InvitationAccepted>().len(), 1);
    app.get("/whoami")
        .with_cookies_from(&signed_in)
        .await
        .assert_see("org_acme member");
}

#[laravel::test(app = create)]
async fn a_bad_invitation_on_password_sign_in_is_a_field_error(app: Application) {
    let fake = FakeWorkos::current().await;
    let token = fake.invite(INVITEE);
    let response = post(&app, "/workos/login")
        .form([
            ("email", "ada@example.net"),
            ("password", "secret"),
            ("invitation_token", token.as_str()),
        ])
        .await;
    assert_eq!(
        flashed_errors(&response),
        json!({ "email": [INVITATION_EMAIL] })
    );
    response.assert_guest();
    assert!(password_grants(&fake).is_empty());
}

#[laravel::test(app = create_with_stale_invitations)]
async fn an_old_invitation_goes_through_the_verify_step_and_is_accepted_after(app: Application) {
    let events = laravel::event::fake();
    let fake = FakeWorkos::current().await;
    let token = fake.invite_to(INVITEE, "org_acme", "admin");
    let mut fields = new_user(INVITEE, "a long passphrase");
    fields.push(("invitation_token", token.clone()));

    let signed_up = post(&app, "/workos/register").form(fields).await;
    signed_up.assert_redirect_to("/login");
    signed_up.assert_session_where::<Value>(PENDING_KEY, |pending| {
        pending["step"] == "verify-email" && pending["invitation"]["id"] == "invitation_fake_1"
    });
    assert!(events.dispatched::<InvitationAccepted>().is_empty());

    let code = fake.last_verification_code(INVITEE).unwrap();
    let signed_in = app
        .post("/workos/email/verify")
        .with_cookies_from(&signed_up)
        .form([("code", code.as_str())])
        .await;
    signed_in.assert_redirect_to("/");
    let accepted = events.dispatched::<InvitationAccepted>();
    assert_eq!(
        accepted.len(),
        1,
        "after the step that finished the sign-in"
    );
    assert_eq!(accepted[0].organization_id.as_deref(), Some("org_acme"));
    app.get("/whoami")
        .with_cookies_from(&signed_in)
        .await
        .assert_see("org_acme admin");
}

#[laravel::test(app = create)]
async fn a_magic_code_accepts_its_checked_invitation(app: Application) {
    let events = laravel::event::fake();
    let fake = FakeWorkos::current().await;

    // A bad token is an error, not "sent", and nothing is sent.
    let refused = post(&app, "/workos/magic-code")
        .form([
            ("email", "someone@example.net"),
            ("invitation_token", "invitation_token_nope"),
        ])
        .await;
    assert_eq!(
        flashed_errors(&refused),
        json!({ "email": [INVITATION_INVALID] })
    );
    assert!(bodies(&fake, Method::POST, "/user_management/magic_auth").is_empty());

    let token = fake.invite_to(INVITEE, "org_acme", "admin");
    let sent = app
        .post("/workos/magic-code")
        .with_cookies_from(&refused)
        .form([("email", INVITEE), ("invitation_token", token.as_str())])
        .await;
    sent.assert_session_has("status", "We sent a code to your email.");
    let code = fake.last_magic_code(INVITEE).unwrap();
    let signed_in = app
        .post("/workos/magic-code/verify")
        .with_cookies_from(&sent)
        .form([("code", code.as_str())])
        .await;
    signed_in.assert_redirect_to("/");
    assert!(fake.invitation_accepted(&token));
    assert_eq!(events.dispatched::<InvitationAccepted>().len(), 1);
}

#[laravel::test(app = create_register_only)]
async fn without_invitations_on_a_token_is_ignored(app: Application) {
    let fake = FakeWorkos::current().await;
    let token = fake.invite(INVITEE);
    let mut fields = new_user(INVITEE, "a long passphrase");
    fields.push(("invitation_token", token.clone()));

    // A plain sign-up, which finds the invited user's email taken.
    let response = post(&app, "/workos/register").form(fields).await;
    assert_eq!(flashed_errors(&response), json!({ "email": [TAKEN] }));
    assert_eq!(updates(&fake), 0);
    assert!(!fake.invitation_accepted(&token));
    assert!(
        fake.requests()
            .iter()
            .all(|r| !r.path.contains("invitations")),
        "the token isn't even looked up"
    );
}

#[laravel::test(app = create)]
async fn the_app_reads_an_invitation_for_its_page(app: Application) {
    let token = FakeWorkos::current()
        .await
        .invite_to(INVITEE, "org_acme", "admin");
    app.get(format!("/invite?invitation_token={token}"))
        .await
        .assert_see(&format!("{INVITEE} org_acme"));
    app.get("/invite?invitation_token=nope")
        .await
        .assert_see("invalid");
}

// --- The authorize URL --------------------------------------------------------------------------

fn authorize_query(response: &TestResponse) -> Vec<(String, String)> {
    let location = response.header("location").expect("a redirect");
    url::Url::parse(location)
        .unwrap()
        .query_pairs()
        .map(|(k, v)| (k.into_owned(), v.into_owned()))
        .collect()
}

#[laravel::test(app = create)]
async fn the_hosted_login_passes_the_invitation_token(app: Application) {
    let response = app
        .get("/workos/login?invitation_token=invitation_token_x")
        .await;
    let query = authorize_query(&response);
    assert!(
        query.contains(&(
            "invitation_token".to_owned(),
            "invitation_token_x".to_owned()
        )),
        "{query:?}"
    );
    assert!(query.contains(&("provider".to_owned(), "authkit".to_owned())));
}

#[laravel::test(app = create_register_only)]
async fn without_invitations_the_hosted_login_drops_the_token(app: Application) {
    let response = app
        .get("/workos/login?invitation_token=invitation_token_x")
        .await;
    assert!(
        authorize_query(&response)
            .iter()
            .all(|(key, _)| key != "invitation_token")
    );
}

// --- The library --------------------------------------------------------------------------------

#[laravel::test(app = create_with_defaults)]
async fn the_app_vouches_for_an_address_it_proved(app: Application) {
    let events = laravel::event::fake();
    // Sign-up routes are off: the library call doesn't need them.
    let response = post(&app, "/invites/1/accept").await;
    response.assert_redirect_to("/invites/1");
    response.assert_authenticated();
    response.assert_session_missing(PENDING_KEY);
    let fake = FakeWorkos::current().await;
    let created = bodies(&fake, Method::POST, USERS);
    assert_eq!(created[0]["email"], "vouched@example.net");
    assert_eq!(created[0]["email_verified"], true);
    assert_eq!(created[0]["first_name"], "Vera");
    assert_eq!(events.dispatched::<UserRegistered>().len(), 1);
}

// --- A store that refuses -----------------------------------------------------------------------

/// An invite-only app's store: no local user for an email at `uninvited.test`.
struct InviteOnly(MemoryStore);

impl UserStore for InviteOnly {
    type User = WorkosUser;

    async fn build(_container: &Container) -> laravel::Result<Self> {
        Ok(Self(MemoryStore::new()))
    }

    async fn find(&self, id: &String) -> laravel::Result<Option<WorkosUser>> {
        self.0.find(id).await
    }

    async fn find_by_workos_id(&self, workos_id: &str) -> laravel::Result<Option<WorkosUser>> {
        self.0.find_by_workos_id(workos_id).await
    }

    async fn sync(&self, profile: &Profile) -> laravel::Result<Synced<WorkosUser>> {
        if profile.email.ends_with("@uninvited.test") {
            return Err(Refused::new("You need an invitation to sign in.").into());
        }
        self.0.sync(profile).await
    }
}

fn create_invite_only() -> Application {
    let fake = FakeWorkos::new(CLIENT).user_with_password(
        profile("user_stranger", "stranger@uninvited.test"),
        "secret",
    );
    let builder = Application::configure()
        .replace_env(env(&[]))
        .with_workos::<InviteOnly>()
        .with_routing(|routing, _| {
            routing.web(|r| {
                r.get("/", page);
                r.get("/login", page);
            });
        });
    TestWorkos::install(builder, &fake).create()
}

/// The session IDs the fake was asked to revoke.
fn revoked(fake: &FakeWorkos) -> Vec<Value> {
    bodies(fake, Method::POST, "/user_management/sessions/revoke")
        .into_iter()
        .map(|body| body["session_id"].clone())
        .collect()
}

#[laravel::test(app = create_invite_only)]
async fn a_refused_user_gets_the_stores_message_and_no_session(app: Application) {
    let events = laravel::event::fake();
    let fake = FakeWorkos::current().await;
    let response = post(&app, "/workos/login")
        .form([("email", "stranger@uninvited.test"), ("password", "secret")])
        .await;
    assert_eq!(
        flashed_errors(&response),
        json!({ "email": ["You need an invitation to sign in."] })
    );
    response.assert_guest();
    response.assert_session_missing(SESSION_KEY);
    assert!(events.dispatched::<SignedIn>().is_empty());
    let revoked = revoked(&fake);
    assert_eq!(
        revoked.len(),
        1,
        "the WorkOS session WorkOS just made is ended"
    );
    assert!(revoked[0].as_str().is_some_and(|sid| !sid.is_empty()));

    // JSON: the same field error.
    let json = post(&app, "/workos/login")
        .json(json!({ "email": "stranger@uninvited.test", "password": "secret" }))
        .await;
    json.assert_unprocessable();
    assert_eq!(
        json.json()["errors"],
        json!({ "email": ["You need an invitation to sign in."] })
    );
}

#[laravel::test(app = create_invite_only)]
async fn the_callback_answers_a_refusal_with_403_and_ends_the_session(app: Application) {
    let fake = FakeWorkos::current().await;
    let response = sign_in(&app, "user_stranger").await;
    response.assert_forbidden();
    response.assert_guest();
    response.assert_session_missing(SESSION_KEY);
    assert_eq!(revoked(&fake).len(), 1);
}
