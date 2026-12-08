//! One-line setup: `Application::configure().with_workos::<DbStore>()`.

use laravel::foundation::ApplicationBuilder;

#[cfg(feature = "session-laravel")]
use crate::store::UserStore;

/// Adds our provider and the auth registration the provider can't make (gap L1).
///
/// ```no_run
/// use laravel_workos::WithWorkos;
/// # #[cfg(feature = "store-workos")]
/// # fn app() -> laravel::Application {
/// laravel::Application::configure()
///     .with_workos::<laravel_workos::store::WorkosApiStore>()
///     .create()
/// # }
/// ```
pub trait WithWorkos: Sized {
    /// session-laravel: our provider, the session guard over `Users<S>`, and the login-page mark.
    ///
    /// For a new app. An app that already has a session guard (such as one from the official
    /// starter kit, with `auth.session::<model::Users<User>>()`) keeps it and adds only
    /// [`WorkosServiceProvider::<ModelStore<User>>`](crate::WorkosServiceProvider) (`store-model`).
    ///
    /// # Panics
    ///
    /// When the app builds, if the app's own `with_auth` registered a session guard before this
    /// call: the framework allows one. The message points at this call and says what to write
    /// instead. If the app's guard is registered after this call, the framework panics there
    /// with its own message. Other `with_auth` calls are fine.
    #[cfg(feature = "session-laravel")]
    #[cfg_attr(docsrs, doc(cfg(feature = "session-laravel")))]
    #[track_caller]
    fn with_workos<S: UserStore>(self) -> Self;

    /// session-sealed: our provider and the login-page mark (no session guard).
    ///
    /// **Not implemented in 0.1** (v0.3): the provider panics at registration.
    #[cfg(feature = "session-sealed")]
    #[cfg_attr(docsrs, doc(cfg(feature = "session-sealed")))]
    fn with_workos_sealed(self) -> Self;
}

impl WithWorkos for ApplicationBuilder {
    #[cfg(feature = "session-laravel")]
    #[track_caller]
    fn with_workos<S: UserStore>(self) -> Self {
        // The closure runs when the app builds, so remember the app's line now.
        let at = std::panic::Location::caller();
        self.with_providers(|providers| {
            providers.add(crate::provider::WorkosServiceProvider::<S>::new());
        })
        .with_auth(move |auth, config| crate::auth::register::<S>(auth, config, at))
    }

    #[cfg(feature = "session-sealed")]
    fn with_workos_sealed(self) -> Self {
        self.with_providers(|providers| {
            providers.add(crate::provider::SealedServiceProvider::new());
        })
        .with_auth(crate::auth::mark_login_page)
    }
}
