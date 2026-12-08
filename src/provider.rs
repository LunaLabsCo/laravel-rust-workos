//! Our service providers: config defaults, singletons, routes, middleware, listeners, commands.

use laravel::config::{Config, Env};
use laravel::container::{Container, Registrar};
use laravel::foundation::ServiceProvider;

use crate::client::Workos;
use crate::config::WorkosConfig;
use crate::error::Error;
use crate::refresh::Refresher;
use crate::verify::Verifier;

/// Sets the `workos` config section from env (the app can override it in `with_config`).
fn set_config(config: &mut Config, env: &Env) {
    config.set(WorkosConfig::from_env(env));
}

/// The [`Workos`], [`Verifier`] and [`Refresher`] singletons, built lazily: `Workos` from the
/// final config (a missing credential fails at first use, like PHP), the verifier and refresher
/// over whichever `Workos` the container holds when they are first resolved.
#[cfg_attr(
    not(feature = "session-laravel"),
    allow(dead_code, reason = "S1 (v0.3) stub")
)]
fn register_workos(app: &mut Registrar) {
    app.singleton(|container: Container| async move {
        Workos::from_config(container.config().section::<WorkosConfig>())
            .map_err(Error::into_laravel)
    });
    app.singleton(|container: Container| async move {
        let workos = container.resolve::<Workos>().await?;
        Ok(Verifier::new(Workos::clone(&workos)))
    });
    app.singleton(|container: Container| async move {
        let workos = container.resolve::<Workos>().await?;
        Ok(Refresher::new(Workos::clone(&workos)))
    });
}

/// Boot: fail on malformed config values (missing credentials are reported at first use).
fn validate(app: &Container) -> laravel::Result<()> {
    app.config()
        .section::<WorkosConfig>()
        .validate()
        .map_err(|error| Error::from(error).into_laravel())
}

/// The provider for session-laravel with store `S`. Added by
/// `with_workos::<S>()`, or by the app itself when it keeps its own session guard:
///
/// ```ignore
/// Application::configure()
///     .with_auth(|auth, _| { auth.session::<model::Users<User>>(); }) // the app's own guard
///     .with_providers(|providers| {
///         providers.add(WorkosServiceProvider::<ModelStore<User>>::new());
///     })
/// ```
///
/// Added alone, it doesn't mark our login route as the login page (only the auth registration
/// can); add `.with_auth(laravel_workos::auth::mark_login_page)` for that.
///
/// Registers:
///
/// - the [`Workos`], [`Verifier`], [`Refresher`], `S` and
///   [`Users<S>`](crate::store::Users) singletons. Each builds lazily and resolves `Workos` from
///   the container when first needed, so a later binding (the app's own, or
///   `testing::TestWorkos::install`) is the one they use. `Users<S>` wraps the one `S` singleton.
/// - the login hook for `S` that our callback and logout use;
/// - `S`'s migrations ([`UserStore::migrations`](crate::store::UserStore), such as `DbStore`'s
///   `users` table), and only `S`'s;
/// - our routes ([`routes::register`](crate::routes::register));
/// - [`WorkosSession<S>`](crate::session::laravel::WorkosSession) at the end of the `web` group,
///   after `StartSession`.
///
/// Boot validates the config, fails when no session guard logs in `S::User` (so a misconfigured
/// app doesn't start, rather than failing after WorkOS used up a login code), and warns when
/// `SESSION_DRIVER=cookie` (the tokens are about 2 KB).
///
/// W* add the webhook route and commands (`webhooks`).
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
        register_workos(app);
        app.singleton(|container: Container| async move { S::build(&container).await });
        app.singleton(|container: Container| async move {
            Ok(crate::store::Users::new(container.resolve::<S>().await?))
        });
        app.instance(crate::session::laravel::SessionLogin::new::<S>());
        #[cfg(any(feature = "store-db", feature = "store-model"))]
        if let Some(migrations) = S::migrations() {
            app.migrations().add(migrations);
        }
        let config = app.config().section::<WorkosConfig>().clone();
        crate::routes::register(app.routing(), &config);
        app.middleware().web(|web| {
            web.append(crate::session::laravel::WorkosSession::<S>::new());
        });
    }

    async fn boot(&self, app: &Container) -> laravel::Result<()> {
        validate(app)?;
        require_session_guard::<S>(app).await?;
        if app.config().session.driver == laravel::config::session::Driver::Cookie {
            tracing::warn!(
                "laravel-rust-workos keeps the WorkOS tokens (about 2 KB) in the session, and \
                 SESSION_DRIVER=cookie stores the whole session in one cookie, close to the \
                 browser's 4 KB limit: use the file, database or redis session driver"
            );
        }
        Ok(())
    }
}

/// Boot: fail when no session guard logs in `S::User`, before a login sends anyone to WorkOS (the
/// callback would fail only after WorkOS used up the code).
///
/// The guard's provider doesn't matter, only its user type: the app's own
/// `auth.session::<model::Users<User>>()` serves `ModelStore<User>`. Reads the framework's auth
/// registry, which `laravel` doesn't re-export (`laravel-rust-http` is pinned exactly; FW-12).
#[cfg(feature = "session-laravel")]
async fn require_session_guard<S: crate::store::UserStore>(app: &Container) -> laravel::Result<()> {
    let registry = app.resolve::<laravel_http::auth::Registry>().await?;
    if registry.definition::<S::User>().is_ok() {
        return Ok(());
    }
    let user = std::any::type_name::<S::User>();
    let store = std::any::type_name::<S>();
    Err(laravel::Error::msg(format!(
        "laravel-rust-workos: no session guard logs in `{user}`, the user type of `{store}`, so \
         WorkOS users can't be signed in. Use `with_workos::<{store}>()`, which registers the guard \
         and our provider, instead of adding `WorkosServiceProvider` by hand. If the app has its \
         own session guard (such as `auth.session::<model::Users<User>>()`), use \
         `WorkosServiceProvider::<ModelStore<User>>` (feature `store-model`), so WorkOS users sign \
         in as your `User`."
    )))
}

/// The provider for session-sealed (v0.3). **Not implemented in 0.1:** registering it panics.
/// Added by
/// [`with_workos_sealed()`](crate::WithWorkos::with_workos_sealed).
///
/// Registers the [`Workos`] and [`Verifier`]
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

    fn register(&self, _app: &mut Registrar) {
        todo!("S1/S3: not implemented in 0.1")
    }

    async fn boot(&self, app: &Container) -> laravel::Result<()> {
        validate(app)?;
        todo!("S4: require WORKOS_COOKIE_PASSWORD")
    }
}
