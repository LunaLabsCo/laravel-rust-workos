//! The `testing` kit (U2): minted tokens verify through the SDK with `FakeWorkos` serving the
//! JWKS, the fake's routes and request log, and `TestWorkos` rebinding the app's service.
//!
//! Everything except the last test runs on plain tokio, with no application context.
#![cfg(feature = "testing")]

use std::time::Duration;

use http::Method;
use laravel_workos::client::Workos;
use laravel_workos::config::WorkosConfig;
use laravel_workos::session::{SESSION_KEY, TokenSet};
use laravel_workos::store::{Profile, WorkosUser};
use laravel_workos::testing::{
    FakeWorkos, MemberBuilder, Outcome, TestWorkos, TokenBuilder, keys, profile,
    session_with_tokens,
};
use serde_json::json;
use workos::helpers::session::{
    SessionData, SessionManager, SessionRefreshOptions, SessionState, seal_session,
};

const CLIENT: &str = "client_test";
/// A fixed 64-hex sealing key; the verifier (U3) uses a random one per process.
const KEY: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
const JWKS: &str = "/sso/jwks/client_test";
const AUTHENTICATE: &str = "/user_management/authenticate";

fn fake() -> (FakeWorkos, Workos) {
    let fake = FakeWorkos::new(CLIENT);
    let workos = fake.workos(&WorkosConfig::default()).expect("workos");
    (fake, workos)
}

fn sealed(tokens: &TokenSet) -> String {
    let data = SessionData {
        access_token: tokens.access_token.clone(),
        refresh_token: tokens.refresh_token.clone(),
        user: None,
        impersonator: tokens.impersonator.clone(),
    };
    seal_session(&data, KEY).expect("seal")
}

async fn authenticate(workos: &Workos, tokens: &TokenSet) -> SessionState {
    SessionManager::new(Some(workos.client()), sealed(tokens), KEY)
        .authenticate()
        .await
}

async fn verify(workos: &Workos, token: String) -> SessionState {
    authenticate(workos, &TokenSet::new(token, "refresh_x")).await
}

#[tokio::test]
async fn minted_token_verifies_through_session_manager() {
    let (fake, workos) = fake();
    let token = TokenBuilder::new("user_01")
        .session("session_01")
        .org("org_01")
        .role("admin")
        .roles(["admin", "billing"])
        .permissions(["projects:update"])
        .build();

    let state = verify(&workos, token).await;

    assert!(state.authenticated, "reason = {}", state.reason);
    assert_eq!(state.session_id, "session_01");
    assert_eq!(state.organization_id, "org_01");
    assert_eq!(state.role, "admin");
    assert_eq!(state.permissions, ["projects:update"]);
    assert_eq!(fake.count(Method::GET, JWKS), 1);
}

#[tokio::test]
async fn plain_token_without_org_or_role_verifies() {
    let (_, workos) = fake();
    let state = verify(&workos, TokenBuilder::new("user_01").build()).await;
    assert!(state.authenticated, "reason = {}", state.reason);
    assert_eq!(state.session_id, "session_test");
    assert_eq!(state.organization_id, "");
}

#[tokio::test]
async fn jwks_is_fetched_once_across_many_verifications() {
    let (fake, workos) = fake();
    let token = TokenBuilder::new("user_01").build();
    for _ in 0..100 {
        assert!(verify(&workos, token.clone()).await.authenticated);
    }
    assert_eq!(fake.count(Method::GET, JWKS), 1);
}

#[tokio::test]
async fn expired_token_needs_refresh() {
    let (_, workos) = fake();
    let state = verify(&workos, TokenBuilder::new("user_01").expired().build()).await;
    assert!(!state.authenticated);
    assert!(state.needs_refresh);
    assert_eq!(state.reason, "session_expired");

    let ttl = TokenBuilder::new("user_01").expires_in(Duration::from_secs(3600));
    assert!(verify(&workos, ttl.build()).await.authenticated);
}

#[tokio::test]
async fn tokens_the_sdk_must_reject_are_invalid_jwt() {
    let (_, workos) = fake();
    let agent = TokenBuilder::new("user_01").claim("sub_type", "agent");
    let widget = TokenBuilder::new("user_01").claim("sub_profile", "widget");
    let no_auth_time = TokenBuilder::new("user_01").claim("auth_time", serde_json::Value::Null);
    let no_sid = TokenBuilder::new("user_01").session("");
    for token in [agent, widget, no_auth_time, no_sid] {
        let state = verify(&workos, token.build()).await;
        assert!(!state.authenticated);
        assert_eq!(state.reason, "invalid_jwt");
    }
}

#[tokio::test]
async fn jwks_is_only_served_for_the_fakes_client_id() {
    let fake = FakeWorkos::new(CLIENT);
    let mut config = WorkosConfig::default();
    config.client_id = "client_other".into();
    config.api_key = "sk_test".into();
    config.redirect_url = "http://localhost/workos/callback".into();
    let other = Workos::with_transport(&config, fake.transport()).expect("workos");

    let state = verify(&other, TokenBuilder::new("user_01").build()).await;

    assert_eq!(state.reason, "invalid_jwt");
    fake.assert_called(Method::GET, "/sso/jwks/client_other");
    assert_eq!(fake.count(Method::GET, JWKS), 0);
}

#[tokio::test]
async fn impersonated_token_round_trips() {
    let (_, workos) = fake();
    let token = TokenBuilder::new("user_01")
        .impersonator("staff@example.com", Some("support ticket"))
        .build();
    let impersonator = serde_json::from_value(json!({
        "email": "staff@example.com",
        "reason": "support ticket",
    }))
    .expect("impersonator");
    let tokens = TokenSet::new(token, "refresh_x").with_impersonator(Some(impersonator));

    let state = authenticate(&workos, &tokens).await;

    assert!(state.authenticated, "reason = {}", state.reason);
    let impersonator = state.impersonator.expect("impersonator from the token");
    assert_eq!(impersonator.email, "staff@example.com");
}

#[tokio::test]
async fn refresh_rotates_with_the_same_claims() {
    let (fake, workos) = fake();
    let tokens = fake.issue(
        TokenBuilder::new("user_01")
            .org("org_01")
            .role("admin")
            .expired(),
    );
    assert!(authenticate(&workos, &tokens).await.needs_refresh);

    let manager = SessionManager::new(Some(workos.client()), sealed(&tokens), KEY);
    let refreshed = manager
        .refresh(SessionRefreshOptions::default())
        .await
        .expect("refresh");

    assert!(refreshed.authenticated, "reason = {}", refreshed.reason);
    let session = refreshed.session.expect("session");
    assert_ne!(
        session.refresh_token.expose(),
        tokens.refresh_token.expose()
    );
    assert_eq!(session.user.expect("user").id, "user_01");
    let rotated = TokenSet::new(session.access_token, session.refresh_token);
    let state = authenticate(&workos, &rotated).await;
    assert!(state.authenticated, "reason = {}", state.reason);
    assert_eq!(state.organization_id, "org_01");
    assert_eq!(state.role, "admin");

    let body = fake
        .requests()
        .into_iter()
        .find(|request| request.path == AUTHENTICATE)
        .and_then(|request| request.body)
        .expect("recorded body");
    assert_eq!(body["grant_type"], "refresh_token");
    assert_eq!(body["refresh_token"], tokens.refresh_token.expose());

    // Refresh tokens are single use, like WorkOS's.
    let reused = manager
        .refresh(SessionRefreshOptions::default())
        .await
        .expect("refresh");
    assert!(!reused.authenticated);
    assert_eq!(reused.reason, "refresh_token_revoked");
}

#[tokio::test]
async fn scripted_refresh_outcomes() {
    let (fake, workos) = fake();
    let refresh = |tokens: TokenSet| {
        let workos = workos.clone();
        async move {
            SessionManager::new(Some(workos.client()), sealed(&tokens), KEY)
                .refresh(SessionRefreshOptions::default())
                .await
                .expect("refresh")
        }
    };

    fake.next_refresh(Outcome::InvalidGrant);
    fake.next_refresh(Outcome::ServerError);
    let first = refresh(fake.issue(TokenBuilder::new("user_01"))).await;
    let second = refresh(fake.issue(TokenBuilder::new("user_01"))).await;
    let third = refresh(fake.issue(TokenBuilder::new("user_01"))).await;

    assert_eq!(first.reason, "refresh_token_revoked");
    assert_eq!(second.reason, "refresh_failed");
    assert!(third.authenticated, "reason = {}", third.reason);
    // POST isn't retried: one request per refresh, so each outcome maps to one call.
    assert_eq!(fake.count(Method::POST, AUTHENTICATE), 3);
}

#[tokio::test]
async fn code_exchange_returns_the_user() {
    let fake = FakeWorkos::new(CLIENT)
        .user(profile("user_01", "taylor@example.com"))
        .user(profile("user_02", "abigail@example.com"));
    let workos = fake.workos(&WorkosConfig::default()).expect("workos");

    let response = workos
        .client()
        .authkit()
        .pkce_code_exchange(workos::helpers::authkit::AuthKitPkceCodeExchangeParams {
            code: "user_02".into(),
            code_verifier: "verifier".into(),
        })
        .await
        .expect("code exchange");

    assert_eq!(response.user.email, "abigail@example.com");
    let tokens = TokenSet::new(response.access_token, response.refresh_token);
    let state = authenticate(&workos, &tokens).await;
    assert!(state.authenticated, "reason = {}", state.reason);

    let body = fake.requests()[0].body.clone().expect("body");
    assert_eq!(body["grant_type"], "authorization_code");
    assert_eq!(body["code_verifier"], "verifier");
}

#[tokio::test]
async fn code_exchange_without_users_is_invalid_grant() {
    let (_, workos) = fake();
    let error = workos
        .client()
        .authkit()
        .pkce_code_exchange(workos::helpers::authkit::AuthKitPkceCodeExchangeParams {
            code: "code".into(),
            code_verifier: "verifier".into(),
        })
        .await
        .expect_err("no users");
    let api = error.api().expect("api error");
    assert_eq!(api.code.as_deref(), Some("invalid_grant"));
}

#[tokio::test]
async fn users_events_and_revocation() {
    let mut taylor = profile("user_01", "taylor@example.com");
    taylor.first_name = Some("Taylor".into());
    let fake = FakeWorkos::new(CLIENT).user(taylor.clone());
    let workos = fake.workos(&WorkosConfig::default()).expect("workos");
    let users = workos.client().user_management();

    let user = users.get_user("user_01").await.expect("get user");
    assert_eq!(Profile::from(user), taylor);

    users.delete_user("user_01").await.expect("delete user");
    let missing = users.get_user("user_01").await.expect_err("deleted");
    assert_eq!(missing.api().expect("api error").status, 404);

    let events = workos
        .client()
        .events()
        .list_events(workos::resources::events::ListEventsParams::new(vec![
            "user.updated".into(),
        ]))
        .await
        .expect("events");
    assert!(events.data.is_empty());

    users
        .revoke_session(
            workos::resources::user_management::RevokeSessionParams::new(workos::RevokeSession {
                session_id: "session_01".into(),
            }),
        )
        .await
        .expect("revoke");

    fake.assert_called(Method::DELETE, "/user_management/users/user_01");
    fake.assert_called(Method::POST, "/user_management/sessions/revoke");
    assert_eq!(fake.count(Method::GET, "/user_management/users/user_01"), 2);
    let revoke = fake.requests().pop().expect("request");
    assert_eq!(revoke.body, Some(json!({ "session_id": "session_01" })));
}

#[tokio::test]
#[should_panic(expected = "expected a `GET /events` request to FakeWorkos")]
async fn assert_called_panics_when_not_called() {
    FakeWorkos::new(CLIENT).assert_called(Method::GET, "/events");
}

#[tokio::test]
async fn assert_not_called_passes_for_another_method_or_path() {
    let (fake, workos) = fake();
    workos
        .client()
        .user_management()
        .get_user("user_01")
        .await
        .expect_err("no such user");
    fake.assert_not_called(Method::DELETE, "/user_management/users/user_01");
    fake.assert_not_called(Method::GET, "/user_management/users/user_02");
}

#[tokio::test]
#[should_panic(
    expected = "expected no `GET /user_management/users/user_01` request to FakeWorkos; it received 1"
)]
async fn assert_not_called_panics_when_called() {
    let (fake, workos) = fake();
    let _ = workos
        .client()
        .user_management()
        .get_user("user_01")
        .await;
    fake.assert_not_called(Method::GET, "/user_management/users/user_01");
}

#[test]
fn jwks_matches_the_key() {
    let jwks = keys::jwks();
    let key = &jwks["keys"][0];
    assert_eq!(key["kid"], keys::KID);
    assert_eq!(key["kty"], "RSA");
    assert!(keys::private_key_pem().contains("PRIVATE KEY"));
}

fn user(id: &str) -> WorkosUser {
    serde_json::from_value(json!({
        "id": id,
        "email": format!("{id}@example.com"),
        "name": null,
        "avatar_url": null,
        "email_verified": true,
    }))
    .expect("user")
}

#[test]
fn member_builder_sets_the_claims() {
    let member = MemberBuilder::new(user("taylor"))
        .workos_id("user_01")
        .org("org_01")
        .role("admin")
        .roles(["admin", "billing"])
        .permissions(["projects:update"])
        .impersonator("staff@example.com", None)
        .build();

    assert_eq!(member.user().id, "taylor");
    let claims = member.claims();
    assert_eq!(claims.sub, "user_01");
    assert_eq!(claims.sid, "session_test");
    assert_eq!(claims.org_id.as_deref(), Some("org_01"));
    assert_eq!(claims.role.as_deref(), Some("admin"));
    assert_eq!(claims.roles, ["admin", "billing"]);
    assert_eq!(claims.permissions, ["projects:update"]);
    assert_eq!(
        claims.impersonator.as_ref().map(|i| i.email.as_str()),
        Some("staff@example.com")
    );

    let plain = MemberBuilder::new(user("abigail")).build();
    assert_eq!(plain.claims().sub, "user_test");
    assert_eq!(plain.claims().org_id, None);
}

#[test]
fn session_with_tokens_holds_the_token_set() {
    let session = session_with_tokens(&TokenSet::new("access", "refresh"));
    assert_eq!(session[SESSION_KEY]["access_token"], "access");
    assert_eq!(session[SESSION_KEY]["refresh_token"], "refresh");
    let back: TokenSet = serde_json::from_value(session[SESSION_KEY].clone()).expect("token set");
    assert_eq!(back.refresh_token.expose(), "refresh");
}

/// Binds a `Workos` for another client ID, like our provider does, to check `install` wins.
struct OtherWorkosProvider;

impl laravel::foundation::ServiceProvider for OtherWorkosProvider {
    fn register(&self, app: &mut laravel::container::Registrar) {
        let other = FakeWorkos::new("client_provider")
            .workos(&WorkosConfig::default())
            .expect("workos");
        app.instance(other);
    }
}

fn app_with_fake() -> laravel::Application {
    let fake = FakeWorkos::new(CLIENT);
    // The provider is added after `install`: install must still win.
    TestWorkos::install(laravel::Application::configure(), &fake)
        .with_providers(|providers| {
            providers.add(OtherWorkosProvider);
        })
        .with_config(|config, _| {
            config.set(WorkosConfig::default());
        })
        .create()
}

#[laravel::test(app = app_with_fake)]
async fn test_workos_rebinds_the_service(_app: laravel::Application) {
    let workos = laravel::resolve::<Workos>().await.expect("workos");
    assert_eq!(workos.client_id(), CLIENT);

    let state = verify(&workos, TokenBuilder::new("user_01").build()).await;
    assert!(state.authenticated, "reason = {}", state.reason);
}
