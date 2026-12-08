//! The Events API poller (Q8): an opt-in schedule task and the `workos:sync-events` command. Pages
//! through `/events` from a cursor kept in the cache and feeds [`EventSync::apply`](super::EventSync::apply).

/// The cache key for the poller's cursor.
pub const CURSOR_KEY: &str = "workos:events:cursor";

/// The event kinds the poller asks for.
pub const EVENT_TYPES: &[&str] = &[
    "user.created",
    "user.updated",
    "user.deleted",
    "organization_membership.created",
    "organization_membership.updated",
    "organization_membership.deleted",
];

/// Pulls events after the stored cursor, applies them, and advances the cursor. Returns how many
/// were applied.
pub async fn poll_once() -> crate::Result<usize> {
    todo!("W4")
}
