//! The auth half of the setup, which a package can't do from its provider (gap L1:
//! `Registrar` has no auth accessor). `WithWorkos::with_workos`
//! calls it; apps that prefer the explicit form write
//! `.with_auth(|auth, config| laravel_workos::auth::<DbStore>(auth, config))`.

use laravel::auth::{__PageKind, AuthConfig};
use laravel::config::Config;

use crate::config::WorkosConfig;
use crate::routes;
#[cfg(feature = "session-laravel")]
use crate::store::{UserStore, Users};

/// Registers the session guard over [`Users<S>`] and, when our routes are on and
/// `WORKOS_MARK_LOGIN_PAGE` isn't `false`, marks our login route as the login page.
///
/// # Panics
///
/// When the app already registered a session guard (the framework allows one).
#[cfg(feature = "session-laravel")]
#[cfg_attr(docsrs, doc(cfg(feature = "session-laravel")))]
pub fn auth<S: UserStore>(auth: &mut AuthConfig, config: &Config) {
    auth.session::<Users<S>>();
    mark_login_page(auth, config);
}

/// Marks our login route as the login page, if enabled (gap L7: `__page` is hidden API; FW-3).
pub(crate) fn mark_login_page(auth: &mut AuthConfig, config: &Config) {
    let enabled = config
        .get::<WorkosConfig>()
        .is_none_or(|c| c.routes.enabled && c.routes.mark_login_page);
    if enabled {
        auth.__page(
            __PageKind::Login,
            routes::login,
            concat!(file!(), ":", line!()),
        );
    }
}
