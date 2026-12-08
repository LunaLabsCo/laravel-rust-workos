use crate::store::UserStore;

/// Applies events to a store, once each (Q10): a cache lock plus a 3-day done mark on the event
/// ID, then the store's `updated_at` guard; a tombstone after `user.deleted`. Needs a shared cache
/// across servers (redis or database), or duplicates dedupe per process only.
#[derive(Debug)]
pub struct EventSync<S> {
    store: std::sync::Arc<S>,
    delete_users: bool,
}

impl<S: UserStore> EventSync<S> {
    /// A sync over `store`. `delete_users` is `WORKOS_SYNC_DELETE`.
    pub fn new(store: std::sync::Arc<S>, delete_users: bool) -> Self {
        Self {
            store,
            delete_users,
        }
    }

    /// Applies one verified event. `Ok(false)` when it was already applied (or isn't a user
    /// change).
    pub async fn apply(&self, event: &workos::EventSchema) -> crate::Result<bool> {
        todo!("W2")
    }
}
