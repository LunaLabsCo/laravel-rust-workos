// W5 (v0.2) stub: the bodies are `todo!()`, so their parameters are unused.
#![allow(unused_variables)]

use std::marker::PhantomData;

use laravel::auth::Authenticatable;
use laravel::container::Container;

#[cfg(feature = "webhooks")]
use super::StoreChange;
use super::{Profile, Synced, UserStore};

/// The app's own Active Record user model, for `ModelStore<M>` (v0.2, not implemented in 0.1).
///
/// The model needs nullable `password` and `remember_token` columns, because the framework's
/// derive requires them (gap L15).
pub trait WorkosModel: Authenticatable + Clone {
    /// The WorkOS user ID column.
    fn workos_id(&self) -> &str;
    /// A new, unsaved model for a WorkOS user seen for the first time.
    fn from_profile(profile: &Profile) -> Self;
    /// Updates the model from a newer profile.
    fn fill(&mut self, profile: &Profile);
}

/// Users in the app's own model (v0.2).
///
/// **Not implemented in 0.1:** every method panics. Use [`DbStore`](super::DbStore) for now.
pub struct ModelStore<M>(PhantomData<fn() -> M>);

impl<M> std::fmt::Debug for ModelStore<M> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ModelStore")
    }
}

impl<M: WorkosModel> UserStore for ModelStore<M> {
    type User = M;

    async fn build(container: &Container) -> laravel::Result<Self> {
        Ok(Self(PhantomData))
    }

    async fn find(&self, id: &M::Id) -> laravel::Result<Option<M>> {
        todo!("W5")
    }

    async fn find_by_workos_id(&self, workos_id: &str) -> laravel::Result<Option<M>> {
        todo!("W5")
    }

    async fn sync(&self, profile: &Profile) -> laravel::Result<Synced<M>> {
        todo!("W5")
    }

    #[cfg(feature = "webhooks")]
    async fn apply(&self, change: &StoreChange) -> laravel::Result<()> {
        todo!("W5")
    }
}
