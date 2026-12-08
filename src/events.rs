//! Events this crate dispatches. Laravel Rust has no auth events of its own (gap L14), so we define
//! ours. Listen with `app.events().listen(|event: Event<SignedIn>| async move { .. })`.
//!
//! Webhook events (`UserCreated`, …) live in `webhooks::events` (`webhooks` feature).

use laravel::event::Event;

/// A user signed in through the callback (session-laravel and sealed).
#[derive(Clone, Debug, Event)]
#[non_exhaustive]
pub struct SignedIn {
    /// The WorkOS user ID.
    pub workos_id: String,
    /// The local user's ID, serialized (`None` in sealed mode, which has no local user).
    pub user_id: Option<serde_json::Value>,
    /// The WorkOS session ID.
    pub session_id: String,
    /// The organization the user signed in to, if any.
    pub organization_id: Option<String>,
}

/// A user signed out through our logout route.
#[derive(Clone, Debug, Event)]
#[non_exhaustive]
pub struct SignedOut {
    /// The WorkOS user ID.
    pub workos_id: String,
    /// The WorkOS session ID that ended.
    pub session_id: String,
}

/// The session middleware refreshed the session's tokens (an expired access token, or one that
/// didn't verify). Dispatched once per WorkOS call, not by the concurrent requests that reuse it.
#[derive(Clone, Debug, Event)]
#[non_exhaustive]
pub struct SessionRefreshed {
    /// The WorkOS user ID.
    pub workos_id: String,
    /// The WorkOS session ID.
    pub session_id: String,
    /// The organization on the new token.
    pub organization_id: Option<String>,
}

/// The session middleware logged the user out: the token was rejected for good, or its refresh
/// failed (Q15, PHP behaviour).
#[derive(Clone, Debug, Event)]
#[non_exhaustive]
pub struct SessionInvalidated {
    /// The WorkOS user ID, when the token verified (an expired token whose refresh failed); `None`
    /// when it didn't, since its claims can't be trusted.
    pub workos_id: Option<String>,
    /// Why the session was dropped.
    pub reason: crate::Reason,
}

/// The callback created a local user for a WorkOS user seen for the first time (PHP dispatches
/// Laravel's `Registered` here).
#[derive(Clone, Debug, Event)]
#[non_exhaustive]
pub struct UserRegistered {
    /// The WorkOS user ID.
    pub workos_id: String,
    /// The local user's ID, serialized.
    pub user_id: serde_json::Value,
    /// The user's email.
    pub email: String,
}
