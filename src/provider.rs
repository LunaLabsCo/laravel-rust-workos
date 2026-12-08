//! Our service providers: config defaults, singletons, routes, middleware, listeners, commands.

use laravel::config::{Config, Env};
use laravel::container::{Container, Registrar};
use laravel::foundation::ServiceProvider;

use crate::config::WorkosConfig;
use crate::error::Error;

/// Sets the `workos` config section from env (the app can override it in `with_config`).
fn set_config(config: &mut Config, env: &Env) {
    config.set(WorkosConfig::from_env(env));
}

/// Boot: fail on malformed config values (missing credentials are reported at first use).
fn validate(app: &Container) -> laravel::Result<()> {
    app.config()
        .section::<WorkosConfig>()
        .validate()
        .map_err(|error| Error::from(error).into_laravel())
}

/// The provider for session-laravel with store `S`. Added by
/// `with_workos::<S>()`.
///
/// Registers: the [`Workos`](crate::client::Workos), [`Verifier`](crate::verify::Verifier),
/// [`Refresher`](crate::refresh::Refresher), `S` and [`Users<S>`](crate::store::Users) singletons;
/// our routes; [`WorkosSession<S>`](crate::session::laravel::WorkosSession) at the end of the `web`
/// group; the webhook route and commands (`webhooks`); `DbStore`'s migration (`store-db`). Boot
/// validates the config and warns when `SESSION_DRIVER=cookie` (the tokens are about 2 KB).
#[cfg(feature = "session-laravel")]
#[cfg_attr(docsrs, doc(cfg(feature = "session-laravel")))]
pub struct WorkosServiceProvider<S>(std::marker::PhantomData<fn() -> S>);

#[cfg(feature = "session-laravel")]
impl<S> WorkosServiceProvider<S> {
    /// The provider.
    pub fn new() -> Self {
        Self(std::marker::PhantomData)
    }
}

#[cfg(feature = "session-laravel")]
impl<S> Default for WorkosServiceProvider<S> {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(feature = "session-laravel")]
impl<S: crate::store::UserStore> ServiceProvider for WorkosServiceProvider<S> {
    fn config(&self, config: &mut Config, env: &Env) {
        set_config(config, env);
    }

    fn register(&self, app: &mut Registrar) {
        todo!("U6: singletons, routes, WorkosSession<S> in web, erased login hook for S")
    }

    async fn boot(&self, app: &Container) -> laravel::Result<()> {
        validate(app)
    }
}

/// The provider for session-sealed (v0.3). Added by
/// [`with_workos_sealed()`](crate::WithWorkos::with_workos_sealed).
///
/// Registers the [`Workos`](crate::client::Workos) and [`Verifier`](crate::verify::Verifier)
/// singletons, [`WorkosGuard`](crate::sealed::WorkosGuard), our routes outside any group,
/// [`SealedSession`](crate::sealed::SealedSession) globally, `EncryptCookies` without our cookies,
/// and `workos:cookie-password`. Boot also requires `WORKOS_COOKIE_PASSWORD`.
#[cfg(feature = "session-sealed")]
#[cfg_attr(docsrs, doc(cfg(feature = "session-sealed")))]
#[derive(Default)]
pub struct SealedServiceProvider(());

#[cfg(feature = "session-sealed")]
impl SealedServiceProvider {
    /// The provider.
    pub fn new() -> Self {
        Self(())
    }
}

#[cfg(feature = "session-sealed")]
impl ServiceProvider for SealedServiceProvider {
    fn config(&self, config: &mut Config, env: &Env) {
        set_config(config, env);
    }

    fn register(&self, app: &mut Registrar) {
        todo!("S1/S3")
    }

    async fn boot(&self, app: &Container) -> laravel::Result<()> {
        validate(app)?;
        todo!("S4: require WORKOS_COOKIE_PASSWORD")
    }
}
