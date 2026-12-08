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
    /// Don't also register a session guard in the app's own `with_auth` (the framework panics on a
    /// second one); other `with_auth` calls are fine.
    #[cfg(feature = "session-laravel")]
    #[cfg_attr(docsrs, doc(cfg(feature = "session-laravel")))]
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
    fn with_workos<S: UserStore>(self) -> Self {
        self.with_providers(|providers| {
            providers.add(crate::provider::WorkosServiceProvider::<S>::new());
        })
        .with_auth(|auth, config| crate::auth::auth::<S>(auth, config))
    }

    #[cfg(feature = "session-sealed")]
    fn with_workos_sealed(self) -> Self {
        self.with_providers(|providers| {
            providers.add(crate::provider::SealedServiceProvider::new());
        })
        .with_auth(crate::auth::mark_login_page)
    }
}
