//! U7: `WorkosSession<S>` verifies the stored tokens on every `web` request, refreshes them once
//! (single-flight) when that can help, logs out when it can't (Q15, PHP), and inserts the
//! `Member<U>`. Driven against `FakeWorkos`.
#![cfg(all(feature = "testing", feature = "session-laravel"))]

use std::future::IntoFuture;
use std::time::Duration;

use laravel::Application;
use laravel::auth::Authenticate;
use laravel::config::Env;
use laravel::foundation::ApplicationBuilder;
use laravel::http::Request;
use laravel::testing::{MakesHttpRequests, TestRequest, TestResponse};
use laravel_workos::abilities::has_permission;
use laravel_workos::events::{SessionInvalidated, SessionRefreshed};
use laravel_workos::session::{SESSION_KEY, TokenSet};
use laravel_workos::store::MemoryStore;
use laravel_workos::testing::{
    FakeWorkos, MemberBuilder, Outcome, TestWorkos, TokenBuilder, profile, session_with_tokens,
};
use laravel_workos::workos::AuthenticateResponseImpersonator;
use laravel_workos::{Member, Reason, WithWorkos, WorkosUser};
use serde_json::Value;

const CLIENT: &str = "client_test";

/// `name` for a member, `guest` otherwise, on a public page.
async fn home(member: Option<Member<WorkosUser>>) -> String {
    member.map_or_else(
        || "guest".to_owned(),
        |m| {
            format!(
                "member {} org={} role={}",
                m.email,
                m.organization().unwrap_or("-"),
                m.role().unwrap_or("-")
            )
        },
    )
}

/// The required extractor, behind `Authenticate`.
async fn me(m: Member<WorkosUser>) -> String {
    format!(
        "me {} sid={} org={}",
        m.email,
        m.session_id(),
        m.organization().unwrap_or("-")
    )
}

/// Authorizes against `Member<U>` on a public route (no `Authenticate`).
async fn ability(request: Request) -> laravel::Result<&'static str> {
    request
        .authorize::<Member<WorkosUser>, _, _>(has_permission::<WorkosUser>, "projects:update")
        .await?;
    Ok("allowed")
}

fn builder(fake: FakeWorkos) -> ApplicationBuilder {
    builder_with(fake, &[])
}

/// [`builder`] with extra env vars.
fn builder_with(fake: FakeWorkos, extra: &[(&str, &str)]) -> ApplicationBuilder {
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
        .into_iter()
        .chain(extra.iter().copied())
        .map(|(key, value)| (key.to_owned(), value.to_owned()))
        .collect(),
    );
    let builder = Application::configure()
        .replace_env(env)
        .with_workos::<MemoryStore>()
        .with_routing(|routing, _| {
            routing.web(|r| {
                r.get("/", home);
                r.get("/me", me).middleware(Authenticate);
                r.get("/ability", ability);
            });
        });
    TestWorkos::install(builder, &fake)
}

fn base_fake() -> FakeWorkos {
    FakeWorkos::new(CLIENT).user(profile("user_01", "taylor@example.com"))
}

fn create() -> Application {
    builder(base_fake()).create()
}

/// `WORKOS_REFRESH_OUTAGE=keep` (Q21, answer B).
fn create_keep() -> Application {
    builder_with(base_fake(), &[("WORKOS_REFRESH_OUTAGE", "keep")]).create()
}

/// WorkOS answers refreshes after 50 ms, so concurrent requests overlap.
fn create_slow_refresh() -> Application {
    builder(base_fake().refresh_latency(Duration::from_millis(50))).create()
}

/// Signs `user_01` in through login + callback; returns the callback response, for its cookies.
async fn signed_in(app: &Application) -> TestResponse {
    let callback = laravel_workos::testing::sign_in(app, "user_01").await;
    callback.assert_authenticated();
    callback
}

/// A request from the signed-in browser whose session holds `tokens` instead of the callback's.
fn with_tokens(request: TestRequest, session: &TestResponse, tokens: &TokenSet) -> TestRequest {
    request
        .with_cookies_from(session)
        .with_session(session_with_tokens(tokens))
}

/// Refresh-token grants FakeWorkos received (code exchanges excluded).
fn refreshes(fake: &FakeWorkos) -> usize {
    fake.requests()
        .iter()
        .filter(|request| {
            request.path == "/user_management/authenticate"
                && request
                    .body
                    .as_ref()
                    .and_then(|body| body.get("grant_type"))
                    .and_then(Value::as_str)
                    == Some("refresh_token")
        })
        .count()
}

/// The response logged the user out: a guest, no tokens, and the next request with its cookies is
/// a guest that isn't redirected again.
async fn assert_logged_out(app: &Application, response: &TestResponse) {
    response.assert_guest();
    response.assert_session_missing(SESSION_KEY);
    app.get("/")
        .with_cookies_from(response)
        .await
        .assert_ok()
        .assert_see("guest");
}

// ------------------------------------------------------------------ valid

#[laravel::test(app = create)]
async fn a_valid_session_gets_its_member(app: Application) {
    let session = signed_in(&app).await;
    app.get("/")
        .with_cookies_from(&session)
        .await
        .assert_ok()
        .assert_see("member taylor@example.com org=- role=-");
    app.get("/me")
        .with_cookies_from(&session)
        .await
        .assert_ok()
        .assert_see("me taylor@example.com");
    assert_eq!(refreshes(&FakeWorkos::current().await), 0);
}

#[laravel::test(app = create)]
async fn the_member_carries_the_tokens_claims(app: Application) {
    let session = signed_in(&app).await;
    let tokens = FakeWorkos::current().await.issue(
        TokenBuilder::new("user_01")
            .session("session_claims")
            .org("org_01")
            .role("admin"),
    );
    with_tokens(app.get("/me"), &session, &tokens)
        .await
        .assert_ok()
        .assert_see("me taylor@example.com sid=session_claims org=org_01");
}

#[laravel::test(app = create)]
async fn guests_and_requests_without_tokens_pass_through(app: Application) {
    app.get("/").await.assert_ok().assert_see("guest");
    app.get("/me").await.assert_redirect_to("/workos/login");
    assert!(
        FakeWorkos::current().await.requests().is_empty(),
        "no WorkOS call for a guest"
    );
}

// ------------------------------------------------------------------ refresh

#[laravel::test(app = create)]
async fn an_expired_token_is_refreshed_and_written_back(app: Application) {
    let events = laravel::event::fake();
    let session = signed_in(&app).await;
    let expired = FakeWorkos::current()
        .await
        .issue(TokenBuilder::new("user_01").org("org_01").expired());

    let response = with_tokens(app.get("/"), &session, &expired).await;

    response
        .assert_ok()
        .assert_see("member taylor@example.com org=org_01");
    assert_eq!(refreshes(&FakeWorkos::current().await), 1);
    let old = expired.refresh_token.expose().to_owned();
    response.assert_session_where::<Value>(SESSION_KEY, |stored| {
        stored["refresh_token"]
            .as_str()
            .is_some_and(|new| new != old)
    });
    let refreshed = events.dispatched::<SessionRefreshed>();
    assert_eq!(refreshed.len(), 1);
    assert_eq!(refreshed[0].workos_id, "user_01");
    assert_eq!(refreshed[0].organization_id.as_deref(), Some("org_01"));

    // The written-back tokens are valid: the next request doesn't refresh again.
    app.get("/me")
        .with_cookies_from(&response)
        .await
        .assert_ok();
    assert_eq!(refreshes(&FakeWorkos::current().await), 1);
}

#[laravel::test(app = create)]
async fn an_invalid_token_gets_one_refresh_like_php(app: Application) {
    // A signature the JWKS can't check (PHP's `decodeAccessToken` fails) → refresh, which works.
    let session = signed_in(&app).await;
    let issued = FakeWorkos::current()
        .await
        .issue(TokenBuilder::new("user_01"));
    let unknown_key = TokenSet::new(
        TokenBuilder::new("user_01").kid("rotated-away").build(),
        issued.refresh_token.expose(),
    );

    let response = with_tokens(app.get("/me"), &session, &unknown_key).await;

    response.assert_ok().assert_see("me taylor@example.com");
    assert_eq!(refreshes(&FakeWorkos::current().await), 1);
    response.assert_authenticated();
}

#[laravel::test(app = create_slow_refresh)]
async fn ten_concurrent_requests_share_one_refresh(app: Application) {
    let events = laravel::event::fake();
    let session = signed_in(&app).await;
    let expired = FakeWorkos::current()
        .await
        .issue(TokenBuilder::new("user_01").expired());

    let requests = (0..10).map(|_| with_tokens(app.get("/me"), &session, &expired).into_future());
    let responses = futures_util::future::join_all(requests).await;

    assert_eq!(
        refreshes(&FakeWorkos::current().await),
        1,
        "exactly one WorkOS refresh call"
    );
    let mut written = Vec::new();
    for response in &responses {
        response.assert_ok().assert_see("me taylor@example.com");
        response.assert_session_where::<Value>(SESSION_KEY, |stored| {
            written.push(stored["refresh_token"].clone());
            true
        });
    }
    written.dedup();
    assert_eq!(written.len(), 1, "every request stored the same new tokens");
    assert_eq!(events.dispatched::<SessionRefreshed>().len(), 1);
}

/// U7b: the request that started the WorkOS refresh is dropped mid-call (its client went away).
/// The call runs detached, so it finishes, and the next request with the same tokens gets the
/// rotated ones instead of presenting the already-rotated refresh token again.
#[laravel::test(app = create_slow_refresh)]
async fn a_dropped_request_does_not_cancel_its_refresh(app: Application) {
    let events = laravel::event::fake();
    let session = signed_in(&app).await;
    let expired = FakeWorkos::current()
        .await
        .issue(TokenBuilder::new("user_01").expired());

    let mut first = Box::pin(with_tokens(app.get("/me"), &session, &expired).into_future());
    tokio::select! {
        _ = &mut first => panic!("the first request finished before WorkOS answered"),
        () = async {
            while refreshes(&FakeWorkos::current().await) == 0 {
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        } => {}
    }
    drop(first);

    let second = with_tokens(app.get("/me"), &session, &expired).await;
    second.assert_ok().assert_see("me taylor@example.com");
    second.assert_session_where::<Value>(SESSION_KEY, |stored| {
        stored["refresh_token"].as_str() != Some(expired.refresh_token.expose())
    });
    assert_eq!(
        refreshes(&FakeWorkos::current().await),
        1,
        "exactly one WorkOS refresh call"
    );
    assert_eq!(events.dispatched::<SessionRefreshed>().len(), 1);
}

// ------------------------------------------------------------------ logout (Q15)

#[laravel::test(app = create)]
async fn an_invalid_token_whose_refresh_fails_logs_out_and_redirects_home(app: Application) {
    let events = laravel::event::fake();
    let session = signed_in(&app).await;
    let unknown_key = FakeWorkos::current()
        .await
        .issue(TokenBuilder::new("user_01").kid("rotated-away"));
    FakeWorkos::current()
        .await
        .next_refresh(Outcome::InvalidGrant);

    let response = with_tokens(app.get("/me"), &session, &unknown_key).await;

    response.assert_redirect_to("/");
    assert_logged_out(&app, &response).await;
    let invalidated = events.dispatched::<SessionInvalidated>();
    assert_eq!(invalidated.len(), 1);
    assert_eq!(invalidated[0].reason, Reason::RefreshTokenRevoked);
    // The token never verified, so its claims aren't trusted.
    assert_eq!(invalidated[0].workos_id, None);
}

#[laravel::test(app = create)]
async fn a_revoked_refresh_token_logs_out(app: Application) {
    let events = laravel::event::fake();
    let session = signed_in(&app).await;
    let expired = FakeWorkos::current()
        .await
        .issue(TokenBuilder::new("user_01").expired());
    FakeWorkos::current()
        .await
        .next_refresh(Outcome::InvalidGrant);

    let response = with_tokens(app.get("/"), &session, &expired).await;

    response.assert_redirect_to("/");
    assert_logged_out(&app, &response).await;
    let invalidated = events.dispatched::<SessionInvalidated>();
    assert_eq!(invalidated.len(), 1);
    assert_eq!(invalidated[0].reason, Reason::RefreshTokenRevoked);
    assert_eq!(invalidated[0].workos_id.as_deref(), Some("user_01"));
}

#[laravel::test(app = create)]
async fn a_workos_outage_during_refresh_logs_out_too(app: Application) {
    // Q15 follows PHP by default; `WORKOS_REFRESH_OUTAGE=keep` is the opt-in 503 branch (below).
    let events = laravel::event::fake();
    let session = signed_in(&app).await;
    let expired = FakeWorkos::current()
        .await
        .issue(TokenBuilder::new("user_01").expired());
    FakeWorkos::current()
        .await
        .next_refresh(Outcome::ServerError);

    let response = with_tokens(app.get("/"), &session, &expired).await;

    response.assert_redirect_to("/");
    assert_logged_out(&app, &response).await;
    assert_eq!(
        events.dispatched::<SessionInvalidated>()[0].reason,
        Reason::RefreshFailed
    );
}

// ------------------------------------------------------------------ WORKOS_REFRESH_OUTAGE=keep

/// Under `keep`, a WorkOS outage during the refresh answers `503` and keeps the session: the
/// tokens stay, nothing is dispatched, and the next request refreshes once WorkOS is back.
async fn assert_outage_keeps_the_session(app: &Application, outage: Outcome) {
    let events = laravel::event::fake();
    let session = signed_in(app).await;
    let fake = FakeWorkos::current().await;
    let expired = fake.issue(TokenBuilder::new("user_01").expired());
    fake.next_refresh(outage);

    let response = with_tokens(app.get("/"), &session, &expired).await;

    response.assert_status(503);
    response.assert_session_present(SESSION_KEY);
    response.assert_authenticated();
    assert!(events.dispatched::<SessionInvalidated>().is_empty());
    assert_eq!(refreshes(&fake), 1);

    // WorkOS is back: the same browser, with the same stored tokens, refreshes (no reused outage).
    app.get("/")
        .with_cookies_from(&session)
        .with_cookies_from(&response)
        .await
        .assert_ok()
        .assert_see("member taylor@example.com");
    assert_eq!(refreshes(&fake), 2);
    assert_eq!(events.dispatched::<SessionRefreshed>().len(), 1);
}

#[laravel::test(app = create_keep)]
async fn keep_answers_503_and_keeps_the_session_when_workos_fails(app: Application) {
    assert_outage_keeps_the_session(&app, Outcome::ServerError).await;
}

#[laravel::test(app = create_keep)]
async fn keep_answers_503_and_keeps_the_session_when_workos_times_out(app: Application) {
    assert_outage_keeps_the_session(&app, Outcome::Timeout).await;
}

#[laravel::test(app = create_keep)]
async fn keep_still_logs_out_a_revoked_refresh_token(app: Application) {
    let events = laravel::event::fake();
    let session = signed_in(&app).await;
    let fake = FakeWorkos::current().await;
    let expired = fake.issue(TokenBuilder::new("user_01").expired());
    fake.next_refresh(Outcome::InvalidGrant);

    let response = with_tokens(app.get("/"), &session, &expired).await;

    response.assert_redirect_to("/");
    assert_logged_out(&app, &response).await;
    assert_eq!(
        events.dispatched::<SessionInvalidated>()[0].reason,
        Reason::RefreshTokenRevoked
    );
}

#[laravel::test(app = create)]
async fn a_timeout_during_refresh_logs_out_by_default(app: Application) {
    let session = signed_in(&app).await;
    let fake = FakeWorkos::current().await;
    let expired = fake.issue(TokenBuilder::new("user_01").expired());
    fake.next_refresh(Outcome::Timeout);

    let response = with_tokens(app.get("/"), &session, &expired).await;

    response.assert_redirect_to("/");
    assert_logged_out(&app, &response).await;
}

#[laravel::test(app = create)]
async fn a_json_request_gets_401_instead_of_a_redirect(app: Application) {
    let session = signed_in(&app).await;
    let expired = FakeWorkos::current()
        .await
        .issue(TokenBuilder::new("user_01").expired());
    FakeWorkos::current()
        .await
        .next_refresh(Outcome::InvalidGrant);

    let response = with_tokens(app.get("/me"), &session, &expired)
        .header("accept", "application/json")
        .await;

    response.assert_status(401);
    assert_logged_out(&app, &response).await;
}

#[laravel::test(app = create)]
async fn an_impersonator_mismatch_logs_out_without_a_refresh(app: Application) {
    let events = laravel::event::fake();
    let session = signed_in(&app).await;
    let mut tokens = FakeWorkos::current()
        .await
        .issue(TokenBuilder::new("user_01"));
    tokens.impersonator = Some(AuthenticateResponseImpersonator {
        email: "someone-else@example.com".into(),
        reason: None,
    });

    let response = with_tokens(app.get("/"), &session, &tokens).await;

    response.assert_redirect_to("/");
    assert_logged_out(&app, &response).await;
    assert_eq!(
        refreshes(&FakeWorkos::current().await),
        0,
        "a refresh can't fix a mismatch"
    );
    assert_eq!(
        events.dispatched::<SessionInvalidated>()[0].reason,
        Reason::InvalidJwt
    );
}

#[laravel::test(app = create)]
async fn an_agent_or_widget_token_logs_out_without_a_refresh(app: Application) {
    let session = signed_in(&app).await;
    let agent = FakeWorkos::current()
        .await
        .issue(TokenBuilder::new("user_01").claim("sub_type", "agent"));
    with_tokens(app.get("/"), &session, &agent)
        .await
        .assert_redirect_to("/");

    let session = signed_in(&app).await;
    let widget = FakeWorkos::current()
        .await
        .issue(TokenBuilder::new("user_01").claim("sub_profile", "widget"));
    let response = with_tokens(app.get("/"), &session, &widget).await;
    response.assert_redirect_to("/");
    assert_logged_out(&app, &response).await;

    assert_eq!(refreshes(&FakeWorkos::current().await), 0);
}

#[laravel::test(app = create)]
async fn a_broken_session_does_not_block_a_new_login(app: Application) {
    // The login and callback routes skip the check, like PHP (its middleware isn't on them).
    let session = signed_in(&app).await;
    let broken = TokenSet::new("not.a.jwt", "refresh_unknown");
    let login = with_tokens(app.get("/workos/login"), &session, &broken).await;
    login.assert_redirect();
    assert!(
        login
            .header("location")
            .is_some_and(|to| to.starts_with("https://api.workos.com/user_management/authorize"))
    );
    assert_eq!(refreshes(&FakeWorkos::current().await), 0);
}

// ------------------------------------------------------------------ presets and guests

#[laravel::test(app = create)]
async fn plain_acting_as_member_passes_authenticate(app: Application) {
    // The middleware copies the preset member's user to the session guard (U0 point 5).
    let user = WorkosUser::from(&profile("user_09", "preset@example.com"));
    let member = MemberBuilder::new(user).org("org_01").build();
    app.get("/me")
        .acting_as(&member)
        .await
        .assert_ok()
        .assert_see("me preset@example.com sid=session_test org=org_01");
    assert!(
        FakeWorkos::current().await.requests().is_empty(),
        "a preset skips verification"
    );
}

#[laravel::test(app = create)]
async fn a_guest_authorizing_against_member_gets_403_not_500(app: Application) {
    app.get("/ability").await.assert_status(403);
    app.get("/ability")
        .header("accept", "application/json")
        .await
        .assert_status(403);

    let user = WorkosUser::from(&profile("user_09", "preset@example.com"));
    let allowed = MemberBuilder::new(user.clone())
        .org("org_01")
        .permissions(["projects:update"])
        .build();
    app.get("/ability")
        .acting_as(&allowed)
        .await
        .assert_ok()
        .assert_see("allowed");
    let denied = MemberBuilder::new(user).org("org_01").build();
    app.get("/ability")
        .acting_as(&denied)
        .await
        .assert_status(403);
}
