use std::collections::HashMap;
use std::sync::{PoisonError, RwLock};

use laravel::container::Container;

use super::{Profile, Synced, UserStore, WorkosUser};

/// An in-memory store: seedable, for tests, previews and sandboxes. Users live as long as the
/// process.
///
/// The local ID is the WorkOS user ID. [`sync`](UserStore::sync) creates a user the first time it
/// sees a WorkOS ID and refreshes every field after that: the store only mirrors WorkOS, so there
/// is no app-owned data to keep (PHP's default update only touches `avatar`).
#[derive(Debug, Default)]
pub struct MemoryStore {
    users: RwLock<HashMap<String, WorkosUser>>,
}

impl MemoryStore {
    /// An empty store.
    pub fn new() -> Self {
        Self::default()
    }

    /// Adds (or replaces) a user.
    pub fn seed(&self, user: WorkosUser) {
        self.write().insert(user.id.clone(), user);
    }

    /// Every user, in no particular order.
    pub fn all(&self) -> Vec<WorkosUser> {
        self.read().values().cloned().collect()
    }

    fn get(&self, id: &str) -> Option<WorkosUser> {
        self.read().get(id).cloned()
    }

    // A panic while holding the lock can't leave the map half-written (every write is one
    // `insert`), so a poisoned lock is still safe to use.
    fn read(&self) -> std::sync::RwLockReadGuard<'_, HashMap<String, WorkosUser>> {
        self.users.read().unwrap_or_else(PoisonError::into_inner)
    }

    fn write(&self) -> std::sync::RwLockWriteGuard<'_, HashMap<String, WorkosUser>> {
        self.users.write().unwrap_or_else(PoisonError::into_inner)
    }
}

impl UserStore for MemoryStore {
    type User = WorkosUser;

    async fn build(_container: &Container) -> laravel::Result<Self> {
        Ok(Self::new())
    }

    async fn find(&self, id: &String) -> laravel::Result<Option<WorkosUser>> {
        Ok(self.get(id))
    }

    async fn find_by_workos_id(&self, workos_id: &str) -> laravel::Result<Option<WorkosUser>> {
        Ok(self.get(workos_id))
    }

    async fn sync(&self, profile: &Profile) -> laravel::Result<Synced<WorkosUser>> {
        let user = WorkosUser::from(profile);
        let previous = self.write().insert(user.id.clone(), user.clone());
        Ok(match previous {
            None => Synced::Created(user),
            Some(_) => Synced::Existing(user),
        })
    }
}
