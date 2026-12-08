//! U3: the verifier re-seals stored tokens under an ephemeral key and lets the SDK check them.
//!
//! Runs on plain tokio, with no app context: `FakeWorkos` serves the JWKS in-process and
//! `TokenBuilder` mints the tokens (the `testing` kit).
#![cfg(feature = "testing")]

use std::sync::Arc;

use async_trait::async_trait;
use http::Method;
use laravel_workos::client::workos_client_with;
use laravel_workos::config::WorkosConfig;
use laravel_workos::session::TokenSet;
use laravel_workos::testing::{FakeWorkos, TokenBuilder};
use laravel_workos::verify::Verifier;
use laravel_workos::workos::AuthenticateResponseImpersonator;
use laravel_workos::workos::transport::{HttpRequest, HttpResponse, HttpTransport, TransportError};
use laravel_workos::{Error, Reason, Workos};
use serde_json::{Value, json};

const CLIENT_ID: &str = "client_test";
const JWKS: &str = "/sso/jwks/client_test";

/// A token for `sub` in session `session_01`.
fn mint(sub: &str) -> TokenBuilder {
    TokenBuilder::new(sub).session("session_01")
}

/// A fake WorkOS serving the test JWKS, and a verifier over it.
fn fake() -> (FakeWorkos, Verifier) {
    let fake = FakeWorkos::new(CLIENT_ID);
    let workos = fake.workos(&WorkosConfig::default()).expect("workos");
    (fake, Verifier::new(workos))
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
    let (_, verifier) = fake();
    let token = mint("user_01")
        .org("org_01")
        .role("admin")
        .roles(["admin", "billing"])
        .permissions(["projects:update"])
        .claim("entitlements", json!(["sso"]))
        .claim("feature_flags", json!(["beta"]))
        .build();

    let verified = verifier.verify(&tokens(token)).await.expect("valid");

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
    let (_, verifier) = fake();
    let verified = verifier
        .verify(&tokens(mint("user_01").build()))
        .await
        .expect("valid");
    assert_eq!(verified.claims.org_id, None);
    assert!(verified.claims.roles.is_empty());
}

#[tokio::test]
async fn expired_token_needs_refresh_and_keeps_its_claims() {
    let (_, verifier) = fake();
    let token = mint("user_01")
        .org("org_01")
        .session("session_expired_01")
        .expired()
        .build();

    let verified = verifier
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
    let (_, verifier) = fake();
    let result = verifier
        .verify(&tokens(mint("user_01").expired().kid("other").build()))
        .await;
    assert_logs_out(result, "expired + unknown kid");
}

#[tokio::test]
async fn bad_kid_agent_tokens_and_garbage_log_out() {
    let (_, verifier) = fake();
    let mut tampered = mint("user_01").build();
    tampered.push('x');
    let cases = [
        ("unknown kid", mint("user_01").kid("other").build()),
        (
            "agent token (sub_type)",
            mint("user_01").claim("sub_type", "agent").build(),
        ),
        (
            "widget token (sub_profile)",
            mint("user_01").claim("sub_profile", "widget").build(),
        ),
        ("no sid", mint("user_01").claim("sid", Value::Null).build()),
        ("empty sid", mint("user_01").session("").build()),
        (
            "no auth_time",
            mint("user_01").claim("auth_time", Value::Null).build(),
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
    let (_, verifier) = fake();
    let token = mint("user_01")
        .impersonator("admin@workos.com", Some("support"))
        .build();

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
    let (_, verifier) = fake();
    let token = mint("user_01")
        .impersonator("admin@workos.com", Some("support"))
        .build();
    for stored in [
        impersonator("someone@else.com", Some("support")),
        impersonator("admin@workos.com", Some("other")),
        impersonator("admin@workos.com", None),
    ] {
        let set = tokens(token.clone()).with_impersonator(Some(stored.clone()));
        assert_logs_out(verifier.verify(&set).await, &format!("{stored:?}"));
    }
    // A stored impersonator with a plain token.
    let set = tokens(mint("user_01").build())
        .with_impersonator(Some(impersonator("admin@workos.com", None)));
    assert_logs_out(verifier.verify(&set).await, "plain token");
}

#[tokio::test]
async fn jwks_fetched_once_across_100_verifications_and_verifiers() {
    let fake = FakeWorkos::new(CLIENT_ID);
    let service = fake.workos(&WorkosConfig::default()).expect("workos");
    // The provider builds more than one verifier (session middleware, refresher) from clones of the
    // one `Workos` singleton: they share the client's JWKS cache.
    let first = Verifier::new(service.clone());
    let second = Verifier::new(service.clone());
    for i in 0..100 {
        let verifier = if i % 2 == 0 { &first } else { &second };
        let token = mint(&format!("user_{i:02}")).build();
        verifier.verify(&tokens(token)).await.expect("valid");
    }
    assert_eq!(fake.count(Method::GET, JWKS), 1);
}

#[tokio::test]
async fn a_jwks_outage_logs_out_too() {
    // Q15 / PHP: the SDK reports an unreachable JWKS as `invalid_jwt`, so it logs the user out.
    let verifier = Verifier::new(workos(Arc::new(DownJwks)));
    assert_logs_out(
        verifier.verify(&tokens(mint("user_01").build())).await,
        "JWKS down",
    );
}

#[tokio::test]
async fn the_laravel_transport_outside_an_app_logs_out_instead_of_panicking() {
    let verifier = Verifier::new(workos(Arc::new(laravel_workos::client::LaravelTransport)));
    assert_logs_out(
        verifier.verify(&tokens(mint("user_01").build())).await,
        "outside an application context",
    );
}

#[tokio::test]
async fn debug_does_not_print_the_ephemeral_key() {
    let (_, verifier) = fake();
    let debug = format!("{verifier:?}");
    assert!(debug.starts_with("Verifier"), "{debug}");
    assert!(!debug.contains("ephemeral"), "{debug}");
}

/// U7: which rejections the session middleware logs out on directly, and which get one refresh
/// first (PHP's `ensureAccessTokenIsValid` refreshes whenever the token doesn't decode).
#[test]
fn final_rejections_are_the_ones_a_refresh_cannot_fix() {
    let final_cases = [
        (
            "agent token (sub_type)",
            tokens(mint("user_01").claim("sub_type", "agent").build()),
        ),
        (
            "widget token (sub_profile)",
            tokens(mint("user_01").claim("sub_profile", "widget").build()),
        ),
        (
            "no sid",
            tokens(mint("user_01").claim("sid", Value::Null).build()),
        ),
        (
            "no auth_time",
            tokens(mint("user_01").claim("auth_time", Value::Null).build()),
        ),
        (
            "stored impersonator, plain token",
            tokens(mint("user_01").build())
                .with_impersonator(Some(impersonator("admin@workos.com", None))),
        ),
        (
            "stored impersonator, different reason",
            tokens(
                mint("user_01")
                    .impersonator("admin@workos.com", Some("support"))
                    .build(),
            )
            .with_impersonator(Some(impersonator("admin@workos.com", Some("other")))),
        ),
    ];
    for (case, set) in final_cases {
        assert!(Verifier::is_final_rejection(&set), "{case} should be final");
    }

    let refreshable = [
        ("unknown kid", tokens(mint("user_01").kid("other").build())),
        ("expired", tokens(mint("user_01").expired().build())),
        ("garbage", tokens("not.a.jwt".to_owned())),
        ("empty", tokens(String::new())),
        (
            "matching impersonator",
            tokens(
                mint("user_01")
                    .impersonator("admin@workos.com", Some("support"))
                    .build(),
            )
            .with_impersonator(Some(impersonator("admin@workos.com", Some("support")))),
        ),
        (
            "impersonated token, none stored",
            tokens(
                mint("user_01")
                    .impersonator("admin@workos.com", None)
                    .build(),
            ),
        ),
    ];
    for (case, set) in refreshable {
        assert!(!Verifier::is_final_rejection(&set), "{case} should refresh");
    }
}
