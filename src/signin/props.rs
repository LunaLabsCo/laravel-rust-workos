//! [`props`]: what the app's sign-in page gets, as one `Serialize` struct.

use laravel::http::Request;
use laravel::session::Session;
use serde::Serialize;

use super::continuation::{Factor, Organization, Step};
use super::error::AuthMethods;
use super::pending::{PendingSignIn, TotpEnrolment};

/// The flash key that carries `organization_authentication_methods_required`'s allowed methods to
/// the login page.
pub const AUTH_METHODS_FLASH: &str = "workos_auth_methods";

/// The props of the app's sign-in page: a stable contract (snapshot-tested). The pending token is
/// never in it.
///
/// ```json
/// {
///   "step": "two-factor-enrol",
///   "email": "ada@example.com",
///   "expires_at": 1765190000,
///   "factors": [],
///   "organizations": [],
///   "totp": { "qr_code": "data:image/png;base64,…", "secret": "JBSW…", "uri": "otpauth://…" },
///   "methods": { "password": true, "magic_code": true, "register": false, "reset_password": true,
///                "providers": ["authkit", "GoogleOAuth"], "sso": false },
///   "auth_methods": null
/// }
/// ```
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[non_exhaustive]
pub struct Props {
    /// The step, or `null` when nothing is pending.
    pub step: Option<Step>,
    /// The email being signed in.
    pub email: Option<String>,
    /// Unix seconds when the pending sign-in expires.
    pub expires_at: Option<u64>,
    /// TOTP factors (step `two-factor`).
    pub factors: Vec<Factor>,
    /// Organizations to choose from (step `organization`).
    pub organizations: Vec<Organization>,
    /// The QR code and secret (step `two-factor-enrol` only).
    pub totp: Option<TotpEnrolment>,
    /// Which forms and buttons the page should show.
    pub methods: Methods,
    /// The organization's allowed methods, after `organization_authentication_methods_required`.
    pub auth_methods: Option<AuthMethods>,
}

/// Which sign-in methods are on (`WORKOS_SIGNIN_*`), for the page's forms and buttons.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[non_exhaustive]
pub struct Methods {
    /// The password form (`POST {prefix}/login`).
    pub password: bool,
    /// The email-code form (`POST {prefix}/magic-code`).
    pub magic_code: bool,
    /// The sign-up form (`POST {prefix}/register`).
    pub register: bool,
    /// The forgot-password link (`POST {prefix}/forgot-password`).
    pub reset_password: bool,
    /// The `provider` values `GET {prefix}/login?provider=` accepts.
    pub providers: Vec<String>,
    /// Direct SSO links (`GET {prefix}/login?connection_id=`).
    pub sso: bool,
}

impl Methods {
    fn from_config(config: &crate::config::WorkosConfig) -> Self {
        let signin = &config.signin;
        let routes = config.routes.enabled && signin.routes;
        Self {
            password: routes && signin.password,
            magic_code: routes && signin.magic_code,
            register: routes && signin.register,
            reset_password: routes && signin.password,
            providers: if config.routes.enabled {
                signin.providers.clone()
            } else {
                Vec::new()
            },
            sso: config.routes.enabled && signin.sso,
        }
    }
}

/// The props for the app's sign-in page, from the pending sign-in (if any), the config, and the
/// flashed auth methods.
///
/// ```ignore
/// async fn login_page(pending: Option<PendingSignIn>, request: Request) -> laravel::Result<Page> {
///     let props = laravel_workos::signin::props(&request, pending.as_ref()).await?;
///     inertia::render("Auth/Login", props)
/// }
/// ```
///
/// # Errors
///
/// On the `two-factor-enrol` step, the first read enrols the user's TOTP factor at WorkOS
/// (`create_user_auth_factor`) for the QR code, and keeps it in the pending sign-in, so later reads
/// show the same one. A WorkOS failure there is the crate's server status (`502` for an outage).
pub async fn props(request: &Request, pending: Option<&PendingSignIn>) -> laravel::Result<Props> {
    let config = crate::routes::config();
    let session = request.extension::<Session>();
    let auth_methods = session.and_then(|session| session.get::<AuthMethods>(AUTH_METHODS_FLASH));
    let state = pending.map(PendingSignIn::state);
    let totp = match (state, session) {
        (Some(state), _) if state.step != Step::TwoFactorEnrol => None,
        (Some(state), _) if state.enrolment.is_some() => state.enrolment.clone(),
        (Some(state), Some(session)) => {
            super::two_factor::enrolment_on_read(session, state).await?
        }
        _ => None,
    };
    Ok(Props {
        step: state.map(|s| s.step),
        email: state.map(|s| s.email.clone()),
        expires_at: state.map(super::pending::PendingState::expires_at),
        factors: state.map(|s| s.factors.clone()).unwrap_or_default(),
        organizations: state.map(|s| s.organizations.clone()).unwrap_or_default(),
        totp,
        methods: Methods::from_config(&config),
        auth_methods,
    })
}
