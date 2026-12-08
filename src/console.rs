//! Console commands.
//!
//! **Not implemented in 0.1:** both commands panic (they ship with v0.2 and v0.3).
//!
//! - `workos:cookie-password` (`session-sealed`): prints a new random 64-hex cookie password.
//! - `workos:sync-events` (`webhooks`): runs the Events API poller once.

#[cfg(any(feature = "session-sealed", feature = "webhooks"))]
use laravel::console::{Console, command};

/// `workos:cookie-password`: prints a random 64-hex `WORKOS_COOKIE_PASSWORD`.
#[cfg(feature = "session-sealed")]
#[cfg_attr(docsrs, doc(cfg(feature = "session-sealed")))]
#[command("workos:cookie-password")]
#[allow(unused_variables, reason = "S4 (v0.3) stub")]
pub async fn cookie_password(console: &mut Console) -> laravel::Result<()> {
    todo!("S4")
}

/// `workos:sync-events`: pulls new events from the Events API once and applies them.
#[cfg(feature = "webhooks")]
#[cfg_attr(docsrs, doc(cfg(feature = "webhooks")))]
#[command("workos:sync-events")]
#[allow(unused_variables, reason = "W4 (v0.2) stub")]
pub async fn sync_events(console: &mut Console) -> laravel::Result<()> {
    todo!("W4")
}
