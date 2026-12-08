use std::collections::HashMap;
use std::sync::RwLock;

use laravel::container::Container;

use super::{Profile, Synced, UserStore, WorkosUser};

/// An in-memory store: seedable, for tests, previews and sandboxes. Users live as long as the
/// process.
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
        todo!("U4")
    }

    /// Every user, in no particular order.
    pub fn all(&self) -> Vec<WorkosUser> {
        todo!("U4")
    }
}

impl UserStore for MemoryStore {
    type User = WorkosUser;

    async fn build(container: &Container) -> laravel::Result<Self> {
        Ok(Self::new())
    }

    async fn find(&self, id: &String) -> laravel::Result<Option<WorkosUser>> {
        todo!("U4")
    }

    async fn find_by_workos_id(&self, workos_id: &str) -> laravel::Result<Option<WorkosUser>> {
        todo!("U4")
    }

    async fn sync(&self, profile: &Profile) -> laravel::Result<Synced<WorkosUser>> {
        todo!("U4")
    }
}
