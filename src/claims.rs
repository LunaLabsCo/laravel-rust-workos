//! The claims of a WorkOS access token, decoded from a token that [`crate::verify`] has already
//! verified.
//!
//! The SDK's `SessionState` drops `roles` and `feature_flags`, so after verification we decode the
//! payload ourselves (base64url JSON, no signature check here).

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde::{Deserialize, Serialize};

use crate::error::{Error, Reason};

/// Who is impersonating the user, from the token's `act`/impersonator claim.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Impersonator {
    /// The staff member's email.
    pub email: String,
    /// The reason they gave, if any.
    #[serde(default)]
    pub reason: Option<String>,
}

/// The verified claims of a WorkOS access token.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[non_exhaustive]
pub struct Claims {
    /// The WorkOS user ID (`user_…`).
    pub sub: String,
    /// The WorkOS session ID (`session_…`).
    pub sid: String,
    /// The active organization (`org_…`). Optional: users may sign in without one (Q6).
    #[serde(default)]
    pub org_id: Option<String>,
    /// The user's role slug in `org_id`.
    #[serde(default)]
    pub role: Option<String>,
    /// Every role slug, when the environment's JWT template includes `roles`.
    #[serde(default)]
    pub roles: Vec<String>,
    /// Permission slugs, such as `projects:update`.
    #[serde(default)]
    pub permissions: Vec<String>,
    /// Entitlements, when enabled for the environment.
    #[serde(default)]
    pub entitlements: Vec<String>,
    /// Feature flags, when enabled for the environment.
    #[serde(default)]
    pub feature_flags: Vec<String>,
    /// Expiry, in seconds since the Unix epoch.
    pub exp: i64,
    /// Set when a WorkOS staff member is impersonating the user.
    #[serde(default, alias = "act")]
    pub impersonator: Option<Impersonator>,
}

impl Claims {
    /// Decodes the payload of an access token **without verifying it**. Only call this on a token
    /// that [`crate::verify::Verifier`] has accepted.
    ///
    /// Fails with [`Error::Session`]`(`[`Reason::InvalidJwt`]`)` when the token isn't three
    /// segments, the payload isn't base64url JSON, or a required claim (`sub`, `sid`, `exp`) is
    /// missing.
    pub fn decode_unverified(access_token: &str) -> crate::Result<Self> {
        let invalid = || Error::Session(Reason::InvalidJwt);
        let mut segments = access_token.split('.');
        let (Some(_header), Some(payload), Some(_signature), None) = (
            segments.next(),
            segments.next(),
            segments.next(),
            segments.next(),
        ) else {
            return Err(invalid());
        };
        // Tolerate padding, which some encoders add although JWTs forbid it.
        let bytes = URL_SAFE_NO_PAD
            .decode(payload.trim_end_matches('='))
            .map_err(|_| invalid())?;
        serde_json::from_slice(&bytes).map_err(|_| invalid())
    }

    /// Builds claims for tests and fakes.
    pub fn new(sub: impl Into<String>, sid: impl Into<String>, exp: i64) -> Self {
        Self {
            sub: sub.into(),
            sid: sid.into(),
            org_id: None,
            role: None,
            roles: Vec::new(),
            permissions: Vec::new(),
            entitlements: Vec::new(),
            feature_flags: Vec::new(),
            exp,
            impersonator: None,
        }
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn token(payload: serde_json::Value) -> String {
        let header = URL_SAFE_NO_PAD.encode(br#"{"alg":"RS256","kid":"k"}"#);
        let payload = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&payload).unwrap());
        format!("{header}.{payload}.c2ln")
    }

    #[test]
    fn decodes_every_claim_including_the_ones_session_state_drops() {
        let claims = Claims::decode_unverified(&token(json!({
            "sub": "user_01", "sid": "session_01", "exp": 1_900_000_000,
            "org_id": "org_01", "role": "admin", "roles": ["admin", "billing"],
            "permissions": ["projects:update"], "entitlements": ["sso"],
            "feature_flags": ["beta"],
            "impersonator": { "email": "staff@workos.com", "reason": "support" },
            "iss": "https://api.workos.com", "auth_time": 1_800_000_000,
        })))
        .unwrap();
        assert_eq!(claims.sub, "user_01");
        assert_eq!(claims.sid, "session_01");
        assert_eq!(claims.exp, 1_900_000_000);
        assert_eq!(claims.org_id.as_deref(), Some("org_01"));
        assert_eq!(claims.role.as_deref(), Some("admin"));
        assert_eq!(claims.roles, ["admin", "billing"]);
        assert_eq!(claims.permissions, ["projects:update"]);
        assert_eq!(claims.entitlements, ["sso"]);
        assert_eq!(claims.feature_flags, ["beta"]);
        assert_eq!(
            claims.impersonator,
            Some(Impersonator {
                email: "staff@workos.com".into(),
                reason: Some("support".into())
            })
        );
    }

    #[test]
    fn optional_claims_default_to_empty() {
        let claims = Claims::decode_unverified(&token(
            json!({ "sub": "user_01", "sid": "session_01", "exp": 1 }),
        ))
        .unwrap();
        assert_eq!(claims, Claims::new("user_01", "session_01", 1));
    }

    #[test]
    fn malformed_tokens_are_invalid_jwt() {
        let missing_sid = token(json!({ "sub": "user_01", "exp": 1 }));
        for bad in [
            "",
            "not-a-jwt",
            "a.b",
            "a.b.c.d",
            "a.!!!.c",
            "a.bm90IGpzb24.c",
            missing_sid.as_str(),
        ] {
            let error = Claims::decode_unverified(bad).unwrap_err();
            assert!(
                matches!(error, Error::Session(Reason::InvalidJwt)),
                "{bad:?} gave {error:?}"
            );
        }
    }
}
