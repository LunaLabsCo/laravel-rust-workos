//! Events of the custom sign-in, for an app that sends WorkOS's emails itself
//! (`WORKOS_EMAILS=app`, §7 of `docs/design/custom-signin.md`).

use laravel::event::Event;

/// A magic code was created for `email` (`POST {prefix}/magic-code`). Dispatched only with
/// `WORKOS_EMAILS=app`: mail the code from a listener (`mail::to(..).queue(..)`), and switch the
/// Magic Auth email off in the WorkOS dashboard (Emails → Configuration), or the person gets two.
///
/// Not dispatched for an email WorkOS refused (an unknown one with sign-up off): the route
/// answers "sent" all the same, so nobody learns which emails have accounts.
#[derive(Clone, Event)]
#[non_exhaustive]
pub struct MagicCodeCreated {
    /// The email the code is for.
    pub email: String,
    /// The six-digit code.
    pub code: String,
    /// When the code expires, as WorkOS writes it (RFC 3339; 10 minutes after creation).
    pub expires_at: String,
    /// The WorkOS user ID.
    pub workos_id: String,
}

/// The code stays out of logs.
impl std::fmt::Debug for MagicCodeCreated {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MagicCodeCreated")
            .field("email", &self.email)
            .field("code", &"[redacted]")
            .field("expires_at", &self.expires_at)
            .field("workos_id", &self.workos_id)
            .finish()
    }
}
