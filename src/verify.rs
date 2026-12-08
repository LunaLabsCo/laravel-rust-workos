//! Access-token verification that reuses the SDK's own checks.
//!
//! The SDK keeps its JWT verifier private (`SessionManager::authenticate` only). So for tokens
//! stored in the Laravel session we seal `{access, refresh, user: None, impersonator}` with a
//! per-process random 64-hex key and call `authenticate()`: RS256, `kid`, `sid`, `auth_time`,
//! `sub_type`, impersonator match and the client's JWKS cache all come from the SDK. Then the
//! verified payload is decoded into [`Claims`] for `roles` and `feature_flags`.
//!
//! Proven by the U0 spike (point 6): minted tokens verify, impersonated tokens pass, and 100
//! verifications fetch the JWKS once (the client's own cache).
//!
//! **Caveat:** the SDK reports a JWKS outage and a bad signature alike as `invalid_jwt`, so under
//! Q15 (log out on any failure) a WorkOS/JWKS outage logs signed-in users out.

use crate::claims::Claims;
use crate::client::Workos;
use crate::error::{Reason, Result};
use crate::session::TokenSet;

/// The outcome of verifying a [`TokenSet`].
#[derive(Clone, Debug)]
#[non_exhaustive]
pub struct Verified {
    /// The claims. Filled for a valid token and for an expired-but-verified one.
    pub claims: Claims,
    /// `true` when the token verified but has expired: refresh it.
    pub needs_refresh: bool,
}

/// Verifies access tokens through the SDK.
#[derive(Clone, Debug)]
pub struct Verifier {
    workos: Workos,
    /// A random 64-hex key, made once per process; only ever used to seal and immediately unseal.
    ephemeral_key: String,
}

impl Verifier {
    /// A verifier over the given service, with a fresh ephemeral key.
    pub fn new(workos: Workos) -> Self {
        todo!("U3: random 32 bytes → 64 hex")
    }

    /// Verifies `tokens`. `Ok` with `needs_refresh = true` for an expired token; `Err` with
    /// [`crate::Error::Session`] and a [`Reason`] for anything that must log the user out.
    pub async fn verify(&self, tokens: &TokenSet) -> Result<Verified> {
        todo!(
            "U3: seal with ephemeral_key → SessionManager::authenticate → Claims::decode_unverified"
        )
    }

    /// Maps an SDK `SessionState.reason` into our error.
    pub(crate) fn rejection(reason: &str) -> crate::Error {
        crate::Error::Session(Reason::parse(reason).unwrap_or(Reason::InvalidJwt))
    }
}
