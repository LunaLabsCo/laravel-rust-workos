//! What we keep per signed-in user, and the two session modes.
//!
//! - `laravel` (`session-laravel`, default): the tokens live in the Laravel session; the
//!   framework's session guard holds the local user.
//! - `sealed` (`session-sealed`, v0.3): the tokens live in a sealed `wos-session` cookie; no
//!   session store and no local user lookup.

use serde::{Deserialize, Serialize};
use workos::{AuthenticateResponseImpersonator, SecretString};

#[cfg(feature = "session-laravel")]
#[cfg_attr(docsrs, doc(cfg(feature = "session-laravel")))]
pub mod laravel;
#[cfg(feature = "session-sealed")]
#[cfg_attr(docsrs, doc(cfg(feature = "session-sealed")))]
pub mod sealed;

/// The Laravel session key that holds the [`TokenSet`] (session-laravel).
pub const SESSION_KEY: &str = "workos";

/// The Laravel session key that holds the [`LoginState`] between login and callback (session-laravel).
pub const LOGIN_STATE_KEY: &str = "workos_login";

/// The WorkOS tokens of one signed-in user. Secrets are redacted in `Debug`; serde writes them as
/// plain strings (that's what the session or the seal stores).
#[derive(Clone, Debug, Serialize, Deserialize)]
#[non_exhaustive]
pub struct TokenSet {
    /// The access token (a JWT, about 5 minutes).
    pub access_token: SecretString,
    /// The refresh token (single use; WorkOS rotates it).
    pub refresh_token: SecretString,
    /// Set when a WorkOS staff member is impersonating the user.
    #[serde(default)]
    pub impersonator: Option<AuthenticateResponseImpersonator>,
}

impl TokenSet {
    /// A token set.
    pub fn new(
        access_token: impl Into<SecretString>,
        refresh_token: impl Into<SecretString>,
    ) -> Self {
        Self {
            access_token: access_token.into(),
            refresh_token: refresh_token.into(),
            impersonator: None,
        }
    }

    /// Sets the impersonator.
    #[must_use]
    pub fn with_impersonator(
        mut self,
        impersonator: Option<AuthenticateResponseImpersonator>,
    ) -> Self {
        self.impersonator = impersonator;
        self
    }
}

/// What the login route stores for the callback: the OAuth `state`, the PKCE verifier, and where
/// to return afterwards.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[non_exhaustive]
pub struct LoginState {
    /// The random `state` sent to AuthKit; the callback compares it in constant time.
    pub state: String,
    /// The PKCE code verifier.
    pub code_verifier: SecretString,
    /// The same-origin URL to return to, if the login started from a page.
    pub previous_url: Option<String>,
    /// The WorkOS invitation the login carries (`?invitation_token=` with
    /// `WORKOS_SIGNIN_INVITATIONS=true`), looked up when the login started, so the callback can
    /// dispatch [`InvitationAccepted`](crate::signin::InvitationAccepted) as the custom sign-in
    /// routes do.
    #[cfg(feature = "signin")]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) invitation: Option<crate::signin::Invitation>,
}
