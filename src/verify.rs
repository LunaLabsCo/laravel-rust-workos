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
//! **Caveat:** the SDK reports a JWKS outage and a bad signature alike as `invalid_jwt`. The session
//! middleware answers both with one refresh, which also fails while WorkOS is down, so under Q15
//! (log out on any failure) a WorkOS/JWKS outage logs signed-in users out.

use base64::Engine;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use laravel::crypt::{Cipher, Encrypter};
use workos::helpers::session::{SessionData, SessionManager, seal_session};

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
///
/// Cheap to clone. Every verifier built from clones of one [`Workos`] shares that client's JWKS
/// cache, so the JWKS is fetched once per process (and again only when an unknown `kid` appears).
#[derive(Clone)]
pub struct Verifier {
    workos: Workos,
    /// A random 64-hex key, made once per verifier; only ever used to seal and immediately unseal.
    ephemeral_key: String,
}

impl Verifier {
    /// A verifier over the given service, with a fresh ephemeral key.
    ///
    /// # Panics
    ///
    /// Panics when the operating system can't provide random bytes.
    pub fn new(workos: Workos) -> Self {
        Self {
            workos,
            ephemeral_key: ephemeral_key(),
        }
    }

    /// The service this verifier checks tokens against.
    pub fn workos(&self) -> &Workos {
        &self.workos
    }

    /// Verifies `tokens`. `Ok` with `needs_refresh = true` for an expired token; `Err` with
    /// [`crate::Error::Session`] and a [`Reason`] when the token isn't valid.
    ///
    /// A bad signature, an unknown `kid`, an agent or widget token, a missing `sid` or
    /// `auth_time`, a stored impersonator that doesn't match the token's, and a JWKS that can't be
    /// fetched all report [`Reason::InvalidJwt`]. The session middleware tries one refresh for
    /// them, like PHP, unless [`is_final_rejection`](Self::is_final_rejection) says a refresh
    /// can't help; if the refresh fails too, the user is logged out (Q15).
    pub async fn verify(&self, tokens: &TokenSet) -> Result<Verified> {
        let data = SessionData {
            access_token: tokens.access_token.clone(),
            refresh_token: tokens.refresh_token.clone(),
            // `None` skips the SDK's user-ID check; the guard holds the local user instead.
            user: None,
            impersonator: tokens.impersonator.clone(),
        };
        let sealed = seal_session(&data, &self.ephemeral_key)
            .map_err(|_| Self::rejection(Reason::InvalidSessionCookie.as_str()))?;
        let state = SessionManager::new(Some(self.workos.client()), sealed, &self.ephemeral_key)
            .authenticate()
            .await;

        if !state.authenticated && !state.needs_refresh {
            return Err(Self::rejection(&state.reason));
        }
        // The SDK checked the signature (and, unless expired, `exp`): the payload is trusted now.
        let claims = Claims::decode_unverified(tokens.access_token.expose())?;
        Ok(Verified {
            claims,
            needs_refresh: state.needs_refresh,
        })
    }

    /// Whether a token that failed [`verify`](Self::verify) is one a refresh can't fix, so the
    /// session middleware logs out without trying one.
    ///
    /// The SDK reports every rejection as `invalid_jwt`. Like PHP's `ensureAccessTokenIsValid`, the
    /// middleware answers a bad signature, an unknown `kid` or a JWKS outage with one refresh. These
    /// rejections come from the payload instead, so a refresh can't help (the SDK's own checks,
    /// `wos/src/helpers/session.rs`):
    ///
    /// - an agent or widget token (`sub_type` set, or a `sub_profile` other than `user`), or a
    ///   token without `sid` or `auth_time`: not a user session's token;
    /// - a stored impersonator that the token's doesn't match.
    ///
    /// A payload that doesn't decode isn't final: PHP refreshes on any failure to decode.
    pub fn is_final_rejection(tokens: &TokenSet) -> bool {
        let Some(payload) = payload(tokens.access_token.expose()) else {
            return false;
        };
        let present = |key: &str| payload.get(key).filter(|value| !value.is_null());
        let not_a_user_session = present("sub_type").is_some()
            || present("sub_profile").is_some_and(|profile| profile.as_str() != Some("user"))
            || present("sid")
                .and_then(serde_json::Value::as_str)
                .is_none_or(str::is_empty)
            || present("auth_time").is_none();
        let impersonator_mismatch = tokens.impersonator.as_ref().is_some_and(|stored| {
            present("impersonator")
                .and_then(|signed| {
                    serde_json::from_value::<workos::AuthenticateResponseImpersonator>(
                        signed.clone(),
                    )
                    .ok()
                })
                .is_none_or(|signed| signed.email != stored.email || signed.reason != stored.reason)
        });
        not_a_user_session || impersonator_mismatch
    }

    /// Maps an SDK `SessionState.reason` into our error. An empty reason (which the SDK never
    /// sends for a failure) is [`Reason::InvalidJwt`].
    pub(crate) fn rejection(reason: &str) -> crate::Error {
        crate::Error::Session(Reason::parse(reason).unwrap_or(Reason::InvalidJwt))
    }
}

impl std::fmt::Debug for Verifier {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Verifier")
            .field("workos", &self.workos)
            .finish_non_exhaustive()
    }
}

/// The JSON payload of a JWT, unverified.
fn payload(token: &str) -> Option<serde_json::Map<String, serde_json::Value>> {
    let payload = token.split('.').nth(1)?;
    let bytes = URL_SAFE_NO_PAD.decode(payload.trim_end_matches('=')).ok()?;
    serde_json::from_slice(&bytes).ok()
}

/// 32 random bytes as 64 lowercase hex characters: the format the SDK's seal requires.
fn ephemeral_key() -> String {
    // Laravel's key generator draws from the OS RNG; it returns `base64:<32 bytes>`.
    let key = Encrypter::generate_key(Cipher::Aes256Cbc);
    let bytes = STANDARD
        .decode(key.trim_start_matches("base64:"))
        .expect("Laravel generates valid base64 keys");
    debug_assert_eq!(bytes.len(), 32);
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ephemeral_keys_are_64_hex_and_random() {
        let a = ephemeral_key();
        let b = ephemeral_key();
        assert_eq!(a.len(), 64);
        assert!(
            a.bytes()
                .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase())
        );
        assert_ne!(a, b);
    }

    #[test]
    fn rejections_map_sdk_reasons_and_all_log_out() {
        for (reason, expected) in [
            ("invalid_jwt", Reason::InvalidJwt),
            ("invalid_session_cookie", Reason::InvalidSessionCookie),
            ("no_session_cookie_provided", Reason::NoSession),
            ("", Reason::InvalidJwt),
            ("new_reason", Reason::Other("new_reason".into())),
        ] {
            match Verifier::rejection(reason) {
                crate::Error::Session(got) => {
                    assert_eq!(got, expected);
                    assert!(got.logs_out());
                }
                other => panic!("{reason:?} gave {other:?}"),
            }
        }
    }
}
