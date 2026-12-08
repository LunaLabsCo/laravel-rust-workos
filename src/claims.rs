//! The claims of a WorkOS access token, decoded from a token that [`crate::verify`] has already
//! verified.
//!
//! The SDK's `SessionState` drops `roles` and `feature_flags`, so after verification we decode the
//! payload ourselves (base64url JSON, no signature check here).

use serde::{Deserialize, Serialize};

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
    pub fn decode_unverified(access_token: &str) -> crate::Result<Self> {
        todo!("U3: base64url-decode the middle segment of {access_token:?} and parse it")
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
