//! Typed webhook events (Q11), dispatched after the store write, plus [`WorkosEvent`] for every
//! event kind (typed or not).
//!
//! ```ignore
//! app.events().listen(|event: Event<UserUpdated>| async move { /* event.user */ Ok(()) });
//! ```

use laravel::event::Event;

/// Every webhook or Events API event, untyped.
#[derive(Clone, Debug, Event)]
#[non_exhaustive]
pub struct WorkosEvent {
    /// The event ID (`event_…`).
    pub id: String,
    /// The kind, such as `user.updated`.
    pub event: String,
    /// The event's `data` object.
    pub data: serde_json::Value,
    /// When WorkOS created the event (RFC 3339).
    pub created_at: String,
}

/// `user.created`.
#[derive(Clone, Debug, Event)]
#[non_exhaustive]
pub struct UserCreated {
    /// The user.
    pub user: workos::User,
}

/// `user.updated`.
#[derive(Clone, Debug, Event)]
#[non_exhaustive]
pub struct UserUpdated {
    /// The user, as updated.
    pub user: workos::User,
}

/// `user.deleted`.
#[derive(Clone, Debug, Event)]
#[non_exhaustive]
pub struct UserDeleted {
    /// The user, as it was.
    pub user: workos::User,
}

/// `organization_membership.created`, `.updated` or `.deleted`.
#[derive(Clone, Debug, Event)]
#[non_exhaustive]
pub struct OrganizationMembershipChanged {
    /// The kind, such as `organization_membership.updated`.
    pub event: String,
    /// The membership.
    pub membership: workos::OrganizationMembership,
}

/// `session.created` or `session.revoked`.
#[derive(Clone, Debug, Event)]
#[non_exhaustive]
pub struct SessionChanged {
    /// The kind.
    pub event: String,
    /// The event's `data` object.
    pub data: serde_json::Value,
}

/// `organization.created`, `.updated` or `.deleted`.
#[derive(Clone, Debug, Event)]
#[non_exhaustive]
pub struct OrganizationChanged {
    /// The kind.
    pub event: String,
    /// The organization.
    pub organization: workos::Organization,
}

/// Dispatches the typed event for `event` (if any) and [`WorkosEvent`], in the background.
pub fn dispatch(event: &workos::EventSchema) -> crate::Result<()> {
    todo!("W3: match event.event and re-deserialize data")
}
