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

/// A password reset link to send (`POST {prefix}/forgot-password`, `signin::send_reset_link`).
/// Dispatched only with `WORKOS_EMAILS=app`, and not for an unknown email. WorkOS created the
/// reset token; the app mails the link: `mail::to(..).queue(..)` in the listener, since `url` and
/// `token` let anyone set the password. Its `Debug` output hides both.
#[derive(Clone, Event)]
#[non_exhaustive]
pub struct PasswordResetLinkCreated {
    /// The address to send it to.
    pub email: String,
    /// The reset token (it lasts 15 minutes and works once).
    pub token: String,
    /// The app's reset page (`WORKOS_SIGNIN_RESET_PASSWORD_PAGE`, else `/reset-password`),
    /// absolute, with `?token=`.
    pub url: String,
}

/// The token and the link stay out of logs.
impl std::fmt::Debug for PasswordResetLinkCreated {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PasswordResetLinkCreated")
            .field("email", &self.email)
            .field("token", &"[redacted]")
            .field("url", &"[redacted]")
            .finish()
    }
}

/// A WorkOS invitation was accepted: the sign-in or sign-up that carried its `invitation_token`
/// finished ([`signin::register`](super::register), [`signin::password`](super::password), a
/// magic code, a login through AuthKit or a provider (`GET {prefix}/login?invitation_token=`), or
/// the step that followed one of them). Dispatched after [`SignedIn`](crate::events::SignedIn),
/// whatever sends the emails, and only when the user who signed in has the invited email.
///
/// Through `GET {prefix}/login`, the login looks the token up when it starts; a token that doesn't
/// look up (unknown, no longer pending) still goes to WorkOS, and dispatches nothing.
///
/// It's the hook for an app that gives local roles on acceptance. An organization invitation's
/// membership and role are WorkOS's: they reach [`Member`](crate::Member) through the token's
/// `org_id` and `role` claims.
#[derive(Clone, Debug, Event)]
#[non_exhaustive]
pub struct InvitationAccepted {
    /// The invitation's ID (`invitation_…`).
    pub invitation_id: String,
    /// The organization the invitation added the user to, if any.
    pub organization_id: Option<String>,
    /// The WorkOS user ID.
    pub workos_id: String,
    /// The local user's ID, serialized (as in [`SignedIn`](crate::events::SignedIn)).
    pub user_id: serde_json::Value,
}
