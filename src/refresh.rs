//! Refreshing expired sessions, single-flight per WorkOS session.
//!
//! WorkOS rotates refresh tokens, so two concurrent requests refreshing the same session would make
//! the loser fail with `invalid_grant`. The [`Refresher`] lets one request refresh per `sid` and
//! hands its new [`TokenSet`] to the others (kept for 30 s). It is process-local; servers that
//! share sessions without sticky routing can still race (F4 adds a cache lock).
//!
//! **Failure policy (Q15, PHP behaviour):** refresh only once the access token has expired, and on
//! *any* refresh failure (`refresh_token_revoked`, `refresh_failed`, a WorkOS or JWKS outage) the
//! caller logs the user out, clears the tokens, and redirects to `/` like PHP's
//! `ValidateSessionWithWorkOS`. There is no "503 and keep the session" branch.

use std::time::Duration;

use crate::client::Workos;
use crate::error::Result;
use crate::session::TokenSet;

/// How long a winner's refreshed tokens are reused by concurrent losers.
pub const REUSE_WINDOW: Duration = Duration::from_secs(30);

/// Single-flight refresh, per WorkOS session ID. A container singleton.
#[derive(Debug)]
pub struct Refresher {
    workos: Workos,
}

impl Refresher {
    /// A refresher over the given service.
    pub fn new(workos: Workos) -> Self {
        todo!("U7")
    }

    /// Refreshes `tokens` for session `sid`, or returns the tokens a concurrent caller just got.
    /// Any `Err` means the session is over (Q15): log out.
    pub async fn refresh(&self, sid: &str, tokens: &TokenSet) -> Result<TokenSet> {
        todo!("U7: single-flight on {sid:?}; authenticate_with_refresh_token")
    }
}
