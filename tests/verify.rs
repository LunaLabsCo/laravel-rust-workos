//! U3: the verifier re-seals stored tokens under an ephemeral key and lets the SDK check them.
//!
//! Runs on plain tokio with an in-process JWKS transport (no app context). The token mint below is
//! a local stand-in until U2's `testing::TokenBuilder` lands; swap it then.
#![cfg(feature = "testing")]

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
use jsonwebtoken::jwk::{Jwk, JwkSet};
use jsonwebtoken::{Algorithm, EncodingKey, Header, encode};
use laravel_workos::client::workos_client_with;
use laravel_workos::session::TokenSet;
use laravel_workos::verify::Verifier;
use laravel_workos::workos::AuthenticateResponseImpersonator;
use laravel_workos::workos::transport::{HttpRequest, HttpResponse, HttpTransport, TransportError};
use laravel_workos::{Error, Reason, Workos};
use serde_json::{Map, Value, json};

const KID: &str = "u3-test-key";
const CLIENT_ID: &str = "client_test";
const PEM: &[u8] = include_bytes!("fixtures/u3-verify-key.pem");

fn encoding_key() -> EncodingKey {
    EncodingKey::from_rsa_pem(PEM).expect("rsa pem")
}

fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64
}

/// A minimal token mint: claims that pass every SDK check.
#[derive(Clone)]
struct Mint {
    claims: Map<String, Value>,
    kid: String,
}

impl Mint {
    fn new(sub: &str) -> Self {
        let claims = json!({
            "sub": sub, "sid": "session_01", "iat": now(), "auth_time": now(),
            "exp": now() + 300, "iss": "https://api.workos.com", "client_id": CLIENT_ID,
        });
        Self {
            claims: claims.as_object().unwrap().clone(),
            kid: KID.into(),
        }
    }
    fn set(mut self, key: &str, value: Value) -> Self {
        self.claims.insert(key.into(), value);
        self
    }
    fn remove(mut self, key: &str) -> Self {
        self.claims.remove(key);
        self
    }
    fn expired(self) -> Self {
        let past = now() - 60;
        self.set("exp", json!(past))
    }
    fn kid(mut self, kid: &str) -> Self {
        self.kid = kid.into();
        self
    }
    fn impersonated(self) -> Self {
        self.set(
            "impersonator",
            json!({ "email": "admin@workos.com", "reason": "support" }),
        )
    }
    fn token(&self) -> String {
        let mut header = Header::new(Algorithm::RS256);
        header.kid = Some(self.kid.clone());
        encode(&header, &self.claims, &encoding_key()).expect("mint")
    }
}

/// Serves only the JWKS, counting fetches. Needs no app context.
struct StaticJwks {
    hits: AtomicUsize,
    body: Vec<u8>,
}

impl StaticJwks {
    fn new() -> Arc<Self> {
        let mut jwk = Jwk::from_encoding_key(&encoding_key(), Algorithm::RS256).expect("jwk");
        jwk.common.key_id = Some(KID.into());
        let body = serde_json::to_vec(&JwkSet { keys: vec![jwk] }).unwrap();
        Arc::new(Self {
            hits: AtomicUsize::new(0),
            body,
        })
    }
    fn hits(&self) -> usize {
        self.hits.load(Ordering::SeqCst)
    }
}

#[async_trait]
impl HttpTransport for StaticJwks {
    async fn execute(&self, req: HttpRequest) -> Result<HttpResponse, TransportError> {
        assert!(
            req.url.ends_with(&format!("/sso/jwks/{CLIENT_ID}")),
            "unexpected WorkOS call: {}",
            req.url
        );
        self.hits.fetch_add(1, Ordering::SeqCst);
        Ok(HttpResponse {
            status: http::StatusCode::OK,
            headers: http::HeaderMap::new(),
            body: self.body.clone().into(),
        })
    }
}

/// A JWKS endpoint that is down.
struct DownJwks;

#[async_trait]
impl HttpTransport for DownJwks {
    async fn execute(&self, _: HttpRequest) -> Result<HttpResponse, TransportError> {
        Err(TransportError::connect("connection refused"))
    }
}

fn workos(transport: Arc<dyn HttpTransport>) -> Workos {
    Workos::from_client(workos_client_with(
        "sk_test",
        CLIENT_ID,
        "https://api.workos.com",
        transport,
    ))
}

fn verifier(jwks: &Arc<StaticJwks>) -> Verifier {
    Verifier::new(workos(jwks.clone()))
}

fn tokens(access: String) -> TokenSet {
    TokenSet::new(access, "refresh_x")
}

fn impersonator(email: &str, reason: Option<&str>) -> AuthenticateResponseImpersonator {
    AuthenticateResponseImpersonator {
        email: email.into(),
        reason: reason.map(Into::into),
    }
}

#[track_caller]
fn assert_logs_out(result: laravel_workos::Result<laravel_workos::verify::Verified>, case: &str) {
    match result {
        Err(Error::Session(reason)) => {
            assert_eq!(reason, Reason::InvalidJwt, "{case}");
            assert!(reason.logs_out(), "{case}");
        }
        Err(other) => panic!("{case}: expected a session error, got {other:?}"),
        Ok(verified) => panic!("{case}: expected a rejection, got {verified:?}"),
    }
}

#[tokio::test]
async fn valid_token_verifies_and_reads_roles_from_the_payload() {
    let jwks = StaticJwks::new();
    let token = Mint::new("user_01")
        .set("org_id", json!("org_01"))
        .set("role", json!("admin"))
        .set("roles", json!(["admin", "billing"]))
        .set("permissions", json!(["projects:update"]))
        .set("entitlements", json!(["sso"]))
        .set("feature_flags", json!(["beta"]))
        .token();

    let verified = verifier(&jwks).verify(&tokens(token)).await.expect("valid");

    assert!(!verified.needs_refresh);
    let claims = verified.claims;
    assert_eq!(claims.sub, "user_01");
    assert_eq!(claims.sid, "session_01");
    assert_eq!(claims.org_id.as_deref(), Some("org_01"));
    assert_eq!(claims.role.as_deref(), Some("admin"));
    // `roles` and `feature_flags` aren't in the SDK's SessionState: they come from the payload.
    assert_eq!(claims.roles, ["admin", "billing"]);
    assert_eq!(claims.feature_flags, ["beta"]);
    assert_eq!(claims.permissions, ["projects:update"]);
    assert_eq!(claims.entitlements, ["sso"]);
    assert_eq!(claims.impersonator, None);
}

#[tokio::test]
async fn a_token_without_an_organization_verifies() {
    let jwks = StaticJwks::new();
    let verified = verifier(&jwks)
        .verify(&tokens(Mint::new("user_01").token()))
        .await
        .expect("valid");
    assert_eq!(verified.claims.org_id, None);
    assert!(verified.claims.roles.is_empty());
}

#[tokio::test]
async fn expired_token_needs_refresh_and_keeps_its_claims() {
    let jwks = StaticJwks::new();
    let token = Mint::new("user_01")
        .set("org_id", json!("org_01"))
        .set("sid", json!("session_expired_01"))
        .expired()
        .token();

    let verified = verifier(&jwks)
        .verify(&tokens(token))
        .await
        .expect("an expired but valid token is not an error");

    assert!(verified.needs_refresh);
    // The refresher keys its single flight on the session ID.
    assert_eq!(verified.claims.sid, "session_expired_01");
    assert_eq!(verified.claims.org_id.as_deref(), Some("org_01"));
}

#[tokio::test]
async fn expired_token_with_a_bad_signature_logs_out_instead_of_refreshing() {
    let jwks = StaticJwks::new();
    let result = verifier(&jwks)
        .verify(&tokens(Mint::new("user_01").expired().kid("other").token()))
        .await;
    assert_logs_out(result, "expired + unknown kid");
}

#[tokio::test]
async fn bad_kid_agent_tokens_and_garbage_log_out() {
    let jwks = StaticJwks::new();
    let verifier = verifier(&jwks);
    let mut tampered = Mint::new("user_01").token();
    tampered.push('x');
    let cases = [
        ("unknown kid", Mint::new("user_01").kid("other").token()),
        (
            "agent token (sub_type)",
            Mint::new("user_01").set("sub_type", json!("agent")).token(),
        ),
        (
            "widget token (sub_profile)",
            Mint::new("user_01")
                .set("sub_profile", json!("widget"))
                .token(),
        ),
        ("no sid", Mint::new("user_01").remove("sid").token()),
        (
            "no auth_time",
            Mint::new("user_01").remove("auth_time").token(),
        ),
        ("tampered signature", tampered),
        ("garbage", "not.a.jwt".to_owned()),
        ("empty", String::new()),
    ];
    for (case, token) in cases {
        assert_logs_out(verifier.verify(&tokens(token)).await, case);
    }
}

#[tokio::test]
async fn impersonated_token_passes_and_exposes_the_impersonator() {
    let jwks = StaticJwks::new();
    let verifier = verifier(&jwks);
    let token = Mint::new("user_01").impersonated().token();

    // Stored without an impersonator: the token's own claim is used.
    let verified = verifier
        .verify(&tokens(token.clone()))
        .await
        .expect("valid");
    let signed = verified.claims.impersonator.expect("from the token");
    assert_eq!(signed.email, "admin@workos.com");
    assert_eq!(signed.reason.as_deref(), Some("support"));

    // Stored with the matching impersonator.
    let stored =
        tokens(token).with_impersonator(Some(impersonator("admin@workos.com", Some("support"))));
    assert!(verifier.verify(&stored).await.is_ok());
}

#[tokio::test]
async fn a_stored_impersonator_that_does_not_match_the_token_logs_out() {
    let jwks = StaticJwks::new();
    let verifier = verifier(&jwks);
    let token = Mint::new("user_01").impersonated().token();
    for stored in [
        impersonator("someone@else.com", Some("support")),
        impersonator("admin@workos.com", Some("other")),
        impersonator("admin@workos.com", None),
    ] {
        let set = tokens(token.clone()).with_impersonator(Some(stored.clone()));
        assert_logs_out(verifier.verify(&set).await, &format!("{stored:?}"));
    }
    // A stored impersonator with a plain token.
    let set = tokens(Mint::new("user_01").token())
        .with_impersonator(Some(impersonator("admin@workos.com", None)));
    assert_logs_out(verifier.verify(&set).await, "plain token");
}

#[tokio::test]
async fn jwks_fetched_once_across_100_verifications_and_verifiers() {
    let jwks = StaticJwks::new();
    let service = workos(jwks.clone());
    // The provider builds more than one verifier (session middleware, refresher) from clones of the
    // one `Workos` singleton: they share the client's JWKS cache.
    let first = Verifier::new(service.clone());
    let second = Verifier::new(service.clone());
    for i in 0..100 {
        let verifier = if i % 2 == 0 { &first } else { &second };
        let token = Mint::new(&format!("user_{i:02}")).token();
        verifier.verify(&tokens(token)).await.expect("valid");
    }
    assert_eq!(jwks.hits(), 1);
}

#[tokio::test]
async fn a_jwks_outage_logs_out_too() {
    // Q15 / PHP: the SDK reports an unreachable JWKS as `invalid_jwt`, so it logs the user out.
    let verifier = Verifier::new(workos(Arc::new(DownJwks)));
    assert_logs_out(
        verifier.verify(&tokens(Mint::new("user_01").token())).await,
        "JWKS down",
    );
}

#[tokio::test]
async fn the_laravel_transport_outside_an_app_logs_out_instead_of_panicking() {
    let verifier = Verifier::new(workos(Arc::new(laravel_workos::client::LaravelTransport)));
    assert_logs_out(
        verifier.verify(&tokens(Mint::new("user_01").token())).await,
        "outside an application context",
    );
}

#[tokio::test]
async fn debug_does_not_print_the_ephemeral_key() {
    let verifier = verifier(&StaticJwks::new());
    let debug = format!("{verifier:?}");
    assert!(debug.starts_with("Verifier"), "{debug}");
    assert!(!debug.contains("ephemeral"), "{debug}");
}
