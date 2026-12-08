use std::time::Duration;

use laravel::cache;
use laravel::container::Container;
use serde::{Deserialize, Serialize};

use super::{Profile, Synced, UserStore, WorkosUser};
use crate::client::Workos;
use crate::config::WorkosConfig;

/// How long the "this app has seen the user" marker lives: long enough to stand in for PHP's local
/// row, so [`UserRegistered`](crate::events::UserRegistered) fires once per user, not once per TTL.
const SEEN_TTL: Duration = Duration::from_secs(10 * 365 * 24 * 60 * 60);

/// Users straight from WorkOS, with no local table: `find` reads the laravel cache
/// (`workos:user:{id}`, `WORKOS_USER_CACHE_TTL`) and calls `user_management().get_user` only on a
/// miss. The app picks the cache driver.
///
/// - A user WorkOS doesn't know (`404`) is cached as missing for the same TTL, so a deleted user
///   with a live session doesn't cost an API call per request. Other errors aren't cached.
/// - [`sync`](UserStore::sync) (the callback) writes the fresh profile to the cache, so the first
///   request after login makes no API call. It returns [`Synced::Created`] the first time the app
///   sees the WorkOS ID, tracked by a long-lived `workos:user:{id}:seen` cache marker. Flushing
///   the cache makes every user "new" once more. With the in-memory cache (the framework default)
///   a restart counts as a flush and each process tracks users on its own, so apps that act on
///   `UserRegistered` should use a shared, persistent cache store (redis or database).
///
/// The store resolves [`Workos`] only when it calls the API, so guests, cache hits and an app
/// without WorkOS credentials (such as its test suite) never need the client.
#[derive(Clone, Debug)]
pub struct WorkosApiStore {
    workos: Option<Workos>,
    ttl: std::time::Duration,
}

/// What the cache holds under [`WorkosApiStore::cache_key`]. Not `Option`, because a cached JSON
/// `null` would read back as a miss.
#[derive(Serialize, Deserialize)]
enum Cached {
    Found(WorkosUser),
    Missing,
}

impl Cached {
    fn into_user(self) -> Option<WorkosUser> {
        match self {
            Self::Found(user) => Some(user),
            Self::Missing => None,
        }
    }
}

impl WorkosApiStore {
    /// A store over the given service.
    pub fn new(workos: Workos, ttl: std::time::Duration) -> Self {
        Self {
            workos: Some(workos),
            ttl,
        }
    }

    /// A store that resolves [`Workos`] from the container when it first calls the API (what the
    /// provider registers).
    pub fn lazy(ttl: std::time::Duration) -> Self {
        Self { workos: None, ttl }
    }

    /// The cache key for a WorkOS user ID.
    pub fn cache_key(workos_id: &str) -> String {
        format!("workos:user:{workos_id}")
    }

    /// The cache key of the marker that records the app has seen a WorkOS user ID.
    fn seen_key(workos_id: &str) -> String {
        format!("workos:user:{workos_id}:seen")
    }

    /// The service this store was built with, or `None` when it resolves the container's
    /// [`Workos`] at each API call ([`lazy`](Self::lazy)).
    pub fn workos(&self) -> Option<&Workos> {
        self.workos.as_ref()
    }

    /// How long a user stays cached.
    pub fn ttl(&self) -> std::time::Duration {
        self.ttl
    }

    async fn fetch(&self, workos_id: &str) -> laravel::Result<Cached> {
        let resolved;
        let workos = match &self.workos {
            Some(workos) => workos,
            None => {
                resolved = laravel::resolve::<Workos>().await?;
                &*resolved
            }
        };
        match workos.client().user_management().get_user(workos_id).await {
            Ok(user) => Ok(Cached::Found(WorkosUser::from(&Profile::from(user)))),
            Err(workos::Error::Api(api)) if api.status == 404 => Ok(Cached::Missing),
            Err(error) => Err(crate::Error::from(error).into_laravel()),
        }
    }
}

impl UserStore for WorkosApiStore {
    type User = WorkosUser;

    async fn build(container: &Container) -> laravel::Result<Self> {
        let ttl = container.config().section::<WorkosConfig>().user_cache_ttl;
        Ok(Self::lazy(ttl))
    }

    async fn find(&self, id: &String) -> laravel::Result<Option<WorkosUser>> {
        self.find_by_workos_id(id).await
    }

    async fn find_by_workos_id(&self, workos_id: &str) -> laravel::Result<Option<WorkosUser>> {
        let cached = cache::remember(&Self::cache_key(workos_id), self.ttl, || {
            self.fetch(workos_id)
        })
        .await?;
        Ok(cached.into_user())
    }

    async fn sync(&self, profile: &Profile) -> laravel::Result<Synced<WorkosUser>> {
        let user = WorkosUser::from(profile);
        cache::put(
            &Self::cache_key(&user.id),
            Cached::Found(user.clone()),
            self.ttl,
        )
        .await?;
        let first_time = cache::add(&Self::seen_key(&user.id), true, SEEN_TTL).await?;
        Ok(if first_time {
            Synced::Created(user)
        } else {
            Synced::Existing(user)
        })
    }
}
