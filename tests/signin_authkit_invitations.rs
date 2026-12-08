//! C9: `InvitationAccepted` on the AuthKit path. `GET {prefix}/login?invitation_token=` (with
//! `WORKOS_SIGNIN_INVITATIONS=true`) looks the invitation up and carries it in the login state, so
//! the callback dispatches the event after `SignedIn`, or the step that a continuation starts
//! does, as the custom sign-in routes do. Only for the invited email.
#![cfg(all(feature = "testing", feature = "signin"))]

use http::Method;
use laravel::Application;
use laravel::config::Env;
use laravel::foundation::ApplicationBuilder;
use laravel::testing::{MakesHttpRequests, TestResponse};

use laravel_workos::WithWorkos;
use laravel_workos::events::SignedIn;
use laravel_workos::signin::InvitationAccepted;
use laravel_workos::store::MemoryStore;
use laravel_workos::testing::{Continue, FakeWorkos, TestWorkos, profile};

const CLIENT: &str = "client_test";
const INVITEE: &str = "invitee@example.net";
const VERIFY_PAGE: &str = "/sign-in/verify";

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
            ("WORKOS_SIGNIN_VERIFY_EMAIL_PAGE", VERIFY_PAGE),
        ]
        .iter()
        .chain(vars)
        .map(|(key, value)| ((*key).to_owned(), (*value).to_owned()))
        .collect(),
    );
    let fake = FakeWorkos::new(CLIENT).user(profile("user_ada", "ada@example.net"));
    let builder = Application::configure()
        .replace_env(env)
        .with_workos::<MemoryStore>()
        .with_routing(|routing, _| {
            routing.web(|r| {
                r.get("/", page);
                r.get(VERIFY_PAGE, page);
            });
        });
    TestWorkos::install(builder, &fake)
}

fn create() -> Application {
    builder(&[("WORKOS_SIGNIN_INVITATIONS", "true")]).create()
}

fn create_without_invitations() -> Application {
    builder(&[]).create()
}

/// `GET /workos/login?invitation_token=…`, then the callback as `workos_id` (the fake's code is
/// the user ID): what `testing::sign_in` does, with the token.
async fn hosted_login(app: &Application, token: &str, workos_id: &str) -> TestResponse {
    let login = app
        .get(format!("/workos/login?invitation_token={token}"))
        .await;
    let location = login.header("location").expect("a redirect to AuthKit");
    let url = url::Url::parse(location).expect("a URL");
    let state = url
        .query_pairs()
        .find(|(key, _)| key == "state")
        .map(|(_, value)| value.into_owned())
        .expect("a state");
    assert!(
        url.query_pairs()
            .any(|(key, value)| key == "invitation_token" && value == token),
        "{location}"
    );
    app.get(format!("/workos/callback?code={workos_id}&state={state}"))
        .with_cookies_from(&login)
        .await
}

fn lookups(fake: &FakeWorkos) -> usize {
    fake.requests()
        .iter()
        .filter(|r| {
            r.method == Method::GET && r.path.starts_with("/user_management/invitations/by_token/")
        })
        .count()
}

#[laravel::test(app = create)]
async fn the_callback_dispatches_the_invitation_the_login_carried(app: Application) {
    let events = laravel::event::fake();
    let fake = FakeWorkos::current().await;
    let token = fake.invite_to(INVITEE, "org_acme", "member");

    let signed_in = hosted_login(&app, &token, "user_invited_1").await;
    signed_in.assert_redirect_to("/");
    signed_in.assert_authenticated();
    assert_eq!(lookups(&fake), 1);

    assert_eq!(events.dispatched::<SignedIn>().len(), 1);
    let accepted = events.dispatched::<InvitationAccepted>();
    assert_eq!(accepted.len(), 1);
    assert_eq!(accepted[0].invitation_id, "invitation_fake_1");
    assert_eq!(accepted[0].organization_id.as_deref(), Some("org_acme"));
    assert_eq!(accepted[0].workos_id, "user_invited_1");
    assert_eq!(accepted[0].user_id, "user_invited_1");
}

#[laravel::test(app = create)]
async fn another_user_signing_in_with_the_token_dispatches_nothing(app: Application) {
    let events = laravel::event::fake();
    let token = FakeWorkos::current().await.invite(INVITEE);

    let signed_in = hosted_login(&app, &token, "user_ada").await;
    signed_in.assert_authenticated();
    assert_eq!(events.dispatched::<SignedIn>().len(), 1);
    assert!(events.dispatched::<InvitationAccepted>().is_empty());
}

#[laravel::test(app = create)]
async fn a_step_after_the_callback_dispatches_it_when_it_finishes(app: Application) {
    let events = laravel::event::fake();
    let fake = FakeWorkos::current().await;
    let token = fake.invite_to(INVITEE, "org_acme", "member");
    fake.next_code_exchange(Continue::VerifyEmail);

    let at_step = hosted_login(&app, &token, "user_invited_1").await;
    at_step.assert_redirect_to(VERIFY_PAGE);
    at_step.assert_guest();
    assert!(events.dispatched::<InvitationAccepted>().is_empty());

    let code = fake.last_verification_code(INVITEE).expect("a code");
    let signed_in = app
        .post("/workos/email/verify")
        .header("sec-fetch-site", "same-origin")
        .with_cookies_from(&at_step)
        .form([("code", code.as_str())])
        .await;
    signed_in.assert_authenticated();
    let accepted = events.dispatched::<InvitationAccepted>();
    assert_eq!(accepted.len(), 1);
    assert_eq!(accepted[0].invitation_id, "invitation_fake_1");
    assert_eq!(accepted[0].workos_id, "user_invited_1");
}

#[laravel::test(app = create)]
async fn a_token_that_does_not_look_up_still_goes_to_workos(app: Application) {
    let events = laravel::event::fake();
    // `hosted_login` checks the token is on the authorization URL.
    let signed_in = hosted_login(&app, "invitation_token_unknown", "user_ada").await;
    signed_in.assert_authenticated();
    assert!(events.dispatched::<InvitationAccepted>().is_empty());
}

#[laravel::test(app = create_without_invitations)]
async fn without_invitations_the_login_looks_nothing_up(app: Application) {
    let events = laravel::event::fake();
    let fake = FakeWorkos::current().await;
    let token = fake.invite(INVITEE);

    let login = app
        .get(format!("/workos/login?invitation_token={token}"))
        .await;
    login.assert_redirect();
    assert_eq!(lookups(&fake), 0);
    let signed_in = laravel_workos::testing::sign_in(&app, "user_invited_1").await;
    signed_in.assert_authenticated();
    assert!(events.dispatched::<InvitationAccepted>().is_empty());
}

#[laravel::test(app = create)]
async fn lookups_are_limited_per_ip_and_the_token_still_goes_through(app: Application) {
    let fake = FakeWorkos::current().await;
    let token = fake.invite(INVITEE);
    for _ in 0..7 {
        let login = app
            .get(format!("/workos/login?invitation_token={token}"))
            .await;
        let location = login.header("location").expect("a redirect to AuthKit");
        assert!(
            location.contains(&format!("invitation_token={token}")),
            "{location}"
        );
    }
    // Six a minute per IP: the seventh login looks nothing up.
    assert_eq!(lookups(&fake), 6);
}
