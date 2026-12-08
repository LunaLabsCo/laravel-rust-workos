use laravel::container::Container;

use super::{Profile, Synced, UserStore, WorkosUser};
use crate::client::Workos;

/// Users straight from WorkOS, with no local table: `find` reads the laravel cache
/// (`workos:user:{id}`, `WORKOS_USER_CACHE_TTL`) and calls `user_management().get_user` only on a
/// miss. The app picks the cache driver.
#[derive(Clone, Debug)]
pub struct WorkosApiStore {
    workos: Workos,
    ttl: std::time::Duration,
}

impl WorkosApiStore {
    /// A store over the given service.
    pub fn new(workos: Workos, ttl: std::time::Duration) -> Self {
        Self { workos, ttl }
    }

    /// The cache key for a WorkOS user ID.
    pub fn cache_key(workos_id: &str) -> String {
        format!("workos:user:{workos_id}")
    }
}

impl UserStore for WorkosApiStore {
    type User = WorkosUser;

    async fn build(container: &Container) -> laravel::Result<Self> {
        todo!("U4: resolve Workos + config ttl")
    }

    async fn find(&self, id: &String) -> laravel::Result<Option<WorkosUser>> {
        todo!("U4: cache::remember, get_user on a miss; 404 → None")
    }

    async fn find_by_workos_id(&self, workos_id: &str) -> laravel::Result<Option<WorkosUser>> {
        todo!("U4: same as find")
    }

    async fn sync(&self, profile: &Profile) -> laravel::Result<Synced<WorkosUser>> {
        todo!("U4: put the profile in the cache; Created when it wasn't cached")
    }
}
