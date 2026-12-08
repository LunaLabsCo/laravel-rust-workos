//! The crate's error type, the session-failure [`Reason`], and their mapping to HTTP statuses.
//!
//! `laravel::Error` already converts from every `std::error::Error` (as a `500`), so `?` on a
//! [`Error`] inside a handler compiles. To keep the right status, convert with
//! [`Error::into_laravel`] (or [`ResultExt::into_laravel`]):
//!
//! ```
//! use laravel_workos::error::{Error, ResultExt};
//!
//! fn check(state_ok: bool) -> laravel::Result<()> {
//!     let result: Result<(), Error> = if state_ok { Ok(()) } else { Err(Error::StateMismatch) };
//!     result.into_laravel()
//! }
//!
//! assert_eq!(check(false).unwrap_err().status(), 403);
//! ```

use std::fmt;

use laravel::http::StatusCode;
use workos::transport::TransportError;

/// A `Result` with this crate's [`Error`].
pub type Result<T, E = Error> = std::result::Result<T, E>;

/// Everything that can go wrong in this crate.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum Error {
    /// A config value is missing or malformed.
    #[error(transparent)]
    Config(#[from] ConfigError),

    /// A WorkOS call ran outside a Laravel Rust application context (no request, command, job or
    /// `laravel::task::spawn`), where Laravel's HTTP client can't run.
    #[error(transparent)]
    OutsideApplication(#[from] OutsideApplication),

    /// The callback's `state` didn't match the one stored at login (PHP: `abort(403)`).
    #[error("the login state does not match; start the login again")]
    StateMismatch,

    /// The callback arrived without a pending login (no stored state or PKCE verifier). A `403`,
    /// like PHP's state check.
    #[error("there is no login in progress; start the login again")]
    NoPendingLogin,

    /// The callback carried an `error` from WorkOS instead of a `code`, or WorkOS rejected the
    /// code (`invalid_grant`: expired, already used, or a PKCE mismatch). See
    /// [`Error::from_code_exchange`].
    #[error("WorkOS returned an error to the callback: {error}{}", description.as_deref().map(|d| format!(" ({d})")).unwrap_or_default())]
    Callback {
        /// The OAuth `error` query parameter.
        error: String,
        /// The OAuth `error_description` query parameter.
        description: Option<String>,
    },

    /// Creating the local user for a first-time WorkOS user broke a unique index other than the
    /// WorkOS ID's, such as `email`: a local user (a password user, say) already has that value,
    /// and the store didn't link the two. A `403`: the sign-in is refused, and no account is taken
    /// over or created.
    ///
    /// With `ModelStore` (`store-model`) this happens when `WorkosModel::find_existing` doesn't return the
    /// existing user: by default (it never links), or because WorkOS hasn't verified the email.
    #[error(
        "WorkOS user {workos_id} can't sign in: a local user already has their email (or another \
         unique value) and isn't linked to them"
    )]
    UserConflict {
        /// The WorkOS user ID that was refused.
        workos_id: String,
    },

    /// The stored session failed verification or refresh. Under Q15 (PHP behaviour) every reason
    /// except [`Reason::SessionExpired`] logs the user out.
    #[error("the WorkOS session is not valid: {0}")]
    Session(Reason),

    /// WorkOS answered with a non-2xx status.
    #[error("WorkOS API error {status}{}: {message}", code.as_deref().map(|c| format!(" ({c})")).unwrap_or_default())]
    Api {
        /// The HTTP status.
        status: u16,
        /// WorkOS's machine-readable code, such as `invalid_grant`.
        code: Option<String>,
        /// WorkOS's message.
        message: String,
        /// The `x-request-id` header, for WorkOS support.
        request_id: Option<String>,
    },

    /// WorkOS could not be reached (connect error, timeout, or another transport failure).
    #[error("could not reach WorkOS: {0}")]
    Network(#[source] TransportError),

    /// A WorkOS response didn't decode.
    #[error("could not decode the WorkOS response: {0}")]
    Decode(#[source] serde_json::Error),

    /// A webhook failed signature or timestamp checks, or its body didn't parse.
    #[error("invalid WorkOS webhook: {0}")]
    Webhook(String),

    /// Sealing or unsealing a cookie failed (wrong password, tampered or truncated value).
    #[error("could not seal or unseal the WorkOS cookie: {0}")]
    Seal(String),

    /// Any other SDK error (builder, JWT, crypto).
    #[error("WorkOS SDK error: {0}")]
    Sdk(String),
}

impl Error {
    /// The HTTP status this error renders as.
    ///
    /// - `403` for a bad or missing login state (PHP's `abort(403)`), and for a WorkOS user whose
    ///   email a local user already has ([`Error::UserConflict`]).
    /// - `400` for what the browser got wrong: a callback `error` or a code WorkOS rejected, and
    ///   webhook signature failures.
    /// - `401` for an invalid session.
    /// - `500` when WorkOS answers a server-side call with a 4xx (a bad API key, a request we
    ///   built wrong): the browser didn't cause it, so it isn't the browser's `4xx`.
    /// - `502`/`503`/`504` when WorkOS fails, rate-limits us (`429` → `503`), or can't be reached.
    /// - `500` for config and programming errors.
    pub fn status(&self) -> StatusCode {
        match self {
            Self::Config(_) | Self::OutsideApplication(_) | Self::Seal(_) | Self::Sdk(_) => {
                StatusCode::INTERNAL_SERVER_ERROR
            }
            Self::StateMismatch | Self::NoPendingLogin | Self::UserConflict { .. } => {
                StatusCode::FORBIDDEN
            }
            Self::Callback { .. } | Self::Webhook(_) => StatusCode::BAD_REQUEST,
            Self::Session(_) => StatusCode::UNAUTHORIZED,
            Self::Api { status: 429, .. } => StatusCode::SERVICE_UNAVAILABLE,
            Self::Api {
                status: 400..=499, ..
            } => StatusCode::INTERNAL_SERVER_ERROR,
            Self::Api { .. } | Self::Decode(_) => StatusCode::BAD_GATEWAY,
            Self::Network(error) => match error.kind {
                workos::transport::TransportErrorKind::Timeout => StatusCode::GATEWAY_TIMEOUT,
                _ => StatusCode::SERVICE_UNAVAILABLE,
            },
        }
    }

    /// Converts into a `laravel::Error` that keeps [`status`](Self::status).
    #[track_caller]
    pub fn into_laravel(self) -> laravel::Error {
        laravel::Error::new(self.status(), self)
    }

    /// The WorkOS API error code, such as `invalid_grant`.
    pub fn code(&self) -> Option<&str> {
        match self {
            Self::Api { code, .. } => code.as_deref(),
            _ => None,
        }
    }

    /// Maps an error from the callback's code exchange. WorkOS's `400` (an expired, reused or
    /// wrong code, or a PKCE mismatch) is the browser's fault, so it becomes [`Error::Callback`]
    /// (`400`); everything else (a bad API key, an outage) keeps its server-side status.
    pub fn from_code_exchange(error: impl Into<Self>) -> Self {
        match error.into() {
            Self::Api {
                status: 400,
                code,
                message,
                ..
            } => Self::Callback {
                error: code.unwrap_or_else(|| "invalid_grant".to_owned()),
                description: Some(message),
            },
            other => other,
        }
    }

    /// Whether WorkOS was unavailable: it answered `5xx` or `429`, or couldn't be reached (a
    /// timeout or a connection failure). The request may succeed later; a `4xx` won't.
    pub fn is_outage(&self) -> bool {
        match self {
            Self::Api { status, .. } => *status >= 500 || *status == 429,
            Self::Network(_) => true,
            _ => false,
        }
    }

    /// Whether WorkOS rejected a refresh token as revoked or already used (`401 invalid_grant`).
    pub fn is_invalid_grant(&self) -> bool {
        matches!(self, Self::Api { status: 400 | 401, code: Some(code), .. } if code == "invalid_grant")
    }
}

impl From<workos::Error> for Error {
    fn from(error: workos::Error) -> Self {
        match error {
            workos::Error::Api(api) => Self::Api {
                status: api.status,
                code: api.code,
                message: api.message,
                request_id: api.request_id,
            },
            workos::Error::Network(transport) => {
                if transport
                    .source
                    .downcast_ref::<OutsideApplication>()
                    .is_some()
                {
                    Self::OutsideApplication(OutsideApplication)
                } else {
                    Self::Network(transport)
                }
            }
            workos::Error::Decode(error) => Self::Decode(error),
            workos::Error::Webhook(message) => Self::Webhook(message),
            workos::Error::Session(message)
            | workos::Error::Crypto(message)
            | workos::Error::VaultCrypto(message) => Self::Seal(message),
            workos::Error::Builder(message) | workos::Error::Jwt(message) => Self::Sdk(message),
        }
    }
}

/// What a WorkOS API error from a user call is about, read from WorkOS's error body (its `code`
/// and `errors[].code`), for an app's own SDK calls such as `create_user` in an import or a
/// console command. The crate's sign-in calls already map these to
/// [`SignInError`](crate::signin::SignInError) (`signin` feature).
///
/// Classify the SDK's error before converting it into [`Error`], which keeps only the top-level
/// code (`user_creation_error` for both a taken and a refused email).
///
/// ```no_run
/// # async fn import(workos: &laravel_workos::Workos, body: laravel_workos::workos::user_management::CreateUserParamsBody) -> Result<(), String> {
/// use laravel_workos::ApiErrorKind;
/// use laravel_workos::workos::user_management::CreateUserParams;
///
/// match workos.client().user_management().create_user(CreateUserParams::new(body)).await {
///     Ok(user) => println!("created {}", user.id),
///     Err(error) if ApiErrorKind::of(&error) == ApiErrorKind::EmailTaken => {
///         // Look the existing user up instead.
///     }
///     Err(error) => return Err(error.to_string()),
/// }
/// # Ok(()) }
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum ApiErrorKind {
    /// The email already has a WorkOS user: `email_not_available` (in `user_creation_error`'s
    /// `errors`, what WorkOS answers today) or `email_already_in_use`.
    EmailTaken,
    /// WorkOS refused the email address: `invalid_email`, or an `errors[]` entry about the email
    /// (`invalid_request_parameters` with `email_required`, `user_creation_error` on field
    /// `email`).
    InvalidEmail,
    /// The password fails WorkOS's policy: `password_strength_error`, or `password_reset_error`
    /// about the password rather than the token. `errors[].code` names each failed rule, such as
    /// `password_too_short` (see `SignInError::WeakPassword` with the `signin` feature).
    WeakPassword,
    /// Anything else: another code, a non-API error (network, decoding), or a body that isn't
    /// WorkOS's JSON.
    Other,
}

impl ApiErrorKind {
    /// Classifies an error from a WorkOS SDK call.
    pub fn of(error: &workos::Error) -> Self {
        let workos::Error::Api(api) = error else {
            return Self::Other;
        };
        let body: ErrorBody = serde_json::from_slice(&api.raw_body).unwrap_or_default();
        let code = body
            .code
            .as_deref()
            .or(body.error.as_deref())
            .or(api.code.as_deref())
            .unwrap_or_default();
        let mut entry_codes = body.errors.iter().filter_map(|e| e.code.as_deref());
        // `user_creation_error` names the reason in `errors[]`; any "already …" there is a taken
        // email (WorkOS has spelled it more than one way).
        let taken_entry =
            |c: &str| is_taken(c) || (code == "user_creation_error" && c.contains("already"));
        if is_taken(code) || entry_codes.clone().any(taken_entry) {
            return Self::EmailTaken;
        }
        match code {
            "invalid_email" => Self::InvalidEmail,
            "invalid_request_parameters" | "user_creation_error"
                if entry_codes.clone().any(|c| c.starts_with("email"))
                    || body
                        .errors
                        .iter()
                        .any(|e| e.field.as_deref() == Some("email")) =>
            {
                Self::InvalidEmail
            }
            "password_strength_error" | "password_reset_error"
                if !entry_codes.any(|c| c.contains("token")) =>
            {
                Self::WeakPassword
            }
            _ => Self::Other,
        }
    }
}

/// WorkOS's error body, as [`ApiErrorKind::of`] reads it.
#[derive(serde::Deserialize, Default)]
#[serde(default)]
struct ErrorBody {
    code: Option<String>,
    error: Option<String>,
    errors: Vec<ErrorEntry>,
}

#[derive(serde::Deserialize, Default)]
#[serde(default)]
struct ErrorEntry {
    code: Option<String>,
    field: Option<String>,
}

/// Whether a WorkOS error code says the email already has a user.
pub(crate) fn is_taken(code: &str) -> bool {
    matches!(
        code,
        "email_already_in_use" | "email_not_available" | "email_taken"
    )
}

/// `.into_laravel()` on a `Result<T, Error>`.
pub trait ResultExt<T> {
    /// Maps the error with [`Error::into_laravel`].
    fn into_laravel(self) -> laravel::Result<T>;
}

impl<T, E: Into<Error>> ResultExt<T> for std::result::Result<T, E> {
    #[track_caller]
    fn into_laravel(self) -> laravel::Result<T> {
        self.map_err(|error| error.into().into_laravel())
    }
}

/// A config value is missing or malformed.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum ConfigError {
    /// A required value is unset.
    #[error("laravel-rust-workos: `{0}` is not set")]
    Missing(&'static str),
    /// A value is set but malformed.
    #[error("laravel-rust-workos: `{key}` {reason}")]
    Invalid {
        /// The env var.
        key: &'static str,
        /// What is wrong with it.
        reason: String,
    },
}

/// The transport's error when a WorkOS call runs outside an application context.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, thiserror::Error)]
#[error(
    "laravel-rust-workos: WorkOS was called outside a Laravel Rust application context; \
     make the call inside a request, command or job, or spawn it with `laravel::task::spawn`"
)]
pub struct OutsideApplication;

/// Why a stored WorkOS session isn't (or is no longer) valid.
///
/// The first four are the SDK's `SessionState.reason` strings; `NoRefreshToken`,
/// `RefreshTokenRevoked` and `RefreshFailed` are `SessionRefreshResult.reason` strings.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Reason {
    /// No tokens (or no cookie) to verify. `no_session_cookie_provided`.
    NoSession,
    /// The sealed cookie didn't unseal. `invalid_session_cookie`.
    InvalidSessionCookie,
    /// The access token failed signature, `kid`, claim or impersonator checks. `invalid_jwt`.
    InvalidJwt,
    /// The access token verified but has expired: refresh it. `session_expired`.
    SessionExpired,
    /// There was no refresh token to refresh with. `no_refresh_token`.
    NoRefreshToken,
    /// WorkOS rejected the refresh token (`401 invalid_grant`). `refresh_token_revoked`.
    RefreshTokenRevoked,
    /// The refresh call failed for another reason (WorkOS or network down). `refresh_failed`.
    RefreshFailed,
    /// A reason string this version doesn't know.
    Other(String),
}

impl Reason {
    /// Parses an SDK reason string. An empty string is `None` (no failure).
    pub fn parse(reason: &str) -> Option<Self> {
        Some(match reason {
            "" => return None,
            "no_session_cookie_provided" => Self::NoSession,
            "invalid_session_cookie" => Self::InvalidSessionCookie,
            "invalid_jwt" => Self::InvalidJwt,
            "session_expired" => Self::SessionExpired,
            "no_refresh_token" => Self::NoRefreshToken,
            "refresh_token_revoked" => Self::RefreshTokenRevoked,
            "refresh_failed" => Self::RefreshFailed,
            other => Self::Other(other.to_owned()),
        })
    }

    /// The SDK's string for this reason.
    pub fn as_str(&self) -> &str {
        match self {
            Self::NoSession => "no_session_cookie_provided",
            Self::InvalidSessionCookie => "invalid_session_cookie",
            Self::InvalidJwt => "invalid_jwt",
            Self::SessionExpired => "session_expired",
            Self::NoRefreshToken => "no_refresh_token",
            Self::RefreshTokenRevoked => "refresh_token_revoked",
            Self::RefreshFailed => "refresh_failed",
            Self::Other(other) => other,
        }
    }

    /// Whether the access token verified but has expired, so the session should be refreshed.
    ///
    /// The session middleware also tries one refresh after [`Reason::InvalidJwt`], like PHP's
    /// `ensureAccessTokenIsValid`, unless the rejection is one a refresh can't fix
    /// ([`Verifier::is_final_rejection`](crate::verify::Verifier::is_final_rejection)).
    pub fn needs_refresh(&self) -> bool {
        matches!(self, Self::SessionExpired)
    }

    /// Whether the session is over once this is the final word. Q15 follows the PHP package: every
    /// failure except an expired token logs the user out, including `refresh_failed`; for
    /// `invalid_jwt` that is after the middleware's one refresh attempt has failed too.
    pub fn logs_out(&self) -> bool {
        !self.needs_refresh()
    }
}

impl fmt::Display for Reason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reasons_round_trip() {
        for s in [
            "no_session_cookie_provided",
            "invalid_session_cookie",
            "invalid_jwt",
            "session_expired",
            "no_refresh_token",
            "refresh_token_revoked",
            "refresh_failed",
            "something_new",
        ] {
            assert_eq!(Reason::parse(s).unwrap().as_str(), s);
        }
        assert_eq!(Reason::parse(""), None);
        assert_eq!(
            Reason::parse("something_new"),
            Some(Reason::Other("something_new".into()))
        );
    }

    #[test]
    fn only_an_expired_token_refreshes_and_everything_else_logs_out() {
        assert!(Reason::SessionExpired.needs_refresh());
        assert!(!Reason::SessionExpired.logs_out());
        for reason in [
            Reason::NoSession,
            Reason::InvalidSessionCookie,
            Reason::InvalidJwt,
            Reason::NoRefreshToken,
            Reason::RefreshTokenRevoked,
            Reason::RefreshFailed,
            Reason::Other("x".into()),
        ] {
            assert!(reason.logs_out(), "{reason} should log out");
            assert!(!reason.needs_refresh());
        }
    }

    fn api(status: u16, code: Option<&str>) -> Error {
        Error::Api {
            status,
            code: code.map(str::to_owned),
            message: "m".into(),
            request_id: None,
        }
    }

    #[test]
    fn statuses() {
        assert_eq!(Error::StateMismatch.status(), 403);
        assert_eq!(Error::NoPendingLogin.status(), 403);
        assert_eq!(
            Error::Callback {
                error: "access_denied".into(),
                description: None
            }
            .status(),
            400
        );
        assert_eq!(Error::Session(Reason::InvalidJwt).status(), 401);
        assert_eq!(
            Error::Config(ConfigError::Missing("WORKOS_API_KEY")).status(),
            500
        );
        assert_eq!(Error::OutsideApplication(OutsideApplication).status(), 500);
        assert_eq!(api(429, None).status(), 503);
        assert_eq!(api(500, None).status(), 502);
        // A 4xx on a server-side call (bad API key, bad request) is our fault, not the browser's.
        for status in [400, 401, 403, 404, 422] {
            assert_eq!(api(status, None).status(), 500, "WorkOS {status}");
        }
        assert_eq!(
            Error::Network(TransportError::timeout(OutsideApplication)).status(),
            504
        );
        assert_eq!(
            Error::Network(TransportError::connect(OutsideApplication)).status(),
            503
        );
        assert_eq!(Error::Webhook("bad".into()).status(), 400);
    }

    #[test]
    fn a_rejected_code_is_the_browsers_fault_but_a_bad_api_key_is_not() {
        let bad_code = Error::from_code_exchange(api(400, Some("invalid_grant")));
        assert!(matches!(&bad_code, Error::Callback { error, .. } if error == "invalid_grant"));
        assert_eq!(bad_code.status(), 400);
        assert_eq!(Error::from_code_exchange(api(401, None)).status(), 500);
        assert_eq!(Error::from_code_exchange(api(503, None)).status(), 502);
    }

    #[test]
    fn into_laravel_keeps_the_status_and_the_error() {
        let error = Error::StateMismatch.into_laravel();
        assert_eq!(error.status(), 403);
        assert!(error.is::<Error>());
        let result: Result<(), Error> = Err(api(503, None));
        assert_eq!(result.into_laravel().unwrap_err().status(), 502);
    }

    #[test]
    fn maps_sdk_errors() {
        let outside: Error =
            workos::Error::Network(TransportError::other(OutsideApplication)).into();
        assert!(matches!(outside, Error::OutsideApplication(_)));
        let network: Error = workos::Error::Network(TransportError::connect("refused")).into();
        assert!(matches!(network, Error::Network(_)));
        let seal: Error = workos::Error::Session("bad".into()).into();
        assert!(matches!(seal, Error::Seal(_)));
        let jwt: Error = workos::Error::Jwt("bad".into()).into();
        assert!(matches!(jwt, Error::Sdk(_)));
        assert!(api(401, Some("invalid_grant")).is_invalid_grant());
        assert!(api(500, None).is_outage());
        assert!(api(503, None).is_outage());
        assert!(api(429, Some("rate_limit_exceeded")).is_outage());
        assert!(!api(401, Some("invalid_grant")).is_outage());
        assert!(!api(400, None).is_outage());
        assert!(Error::Network(TransportError::timeout(OutsideApplication)).is_outage());
        assert!(!Error::OutsideApplication(OutsideApplication).is_outage());
        assert!(!api(401, Some("other")).is_invalid_grant());
        assert_eq!(
            api(400, Some("invalid_grant")).code(),
            Some("invalid_grant")
        );
    }

    fn sdk_api(status: u16, body: serde_json::Value) -> workos::Error {
        let code = body
            .get("code")
            .or_else(|| body.get("error"))
            .and_then(|c| c.as_str())
            .map(str::to_owned);
        workos::Error::Api(Box::new(workos::ApiError {
            status,
            code,
            message: "m".to_owned(),
            request_id: None,
            retry_after: None,
            headers: http::HeaderMap::new(),
            raw_body: bytes::Bytes::from(serde_json::to_vec(&body).unwrap()),
        }))
    }

    #[test]
    fn api_error_kinds() {
        use serde_json::json;
        let kind = |status, body| ApiErrorKind::of(&sdk_api(status, body));
        // What WorkOS answers a taken email today (C0 spike), and the documented code.
        assert_eq!(
            kind(
                400,
                json!({ "message": "Could not create user.", "code": "user_creation_error",
                        "errors": [{ "code": "email_not_available", "message": "This email is not available." }] })
            ),
            ApiErrorKind::EmailTaken
        );
        assert_eq!(
            kind(400, json!({ "code": "email_already_in_use" })),
            ApiErrorKind::EmailTaken
        );
        assert_eq!(
            kind(
                400,
                json!({ "code": "user_creation_error", "errors": [{ "code": "user_already_exists" }] })
            ),
            ApiErrorKind::EmailTaken
        );
        assert_eq!(
            kind(
                422,
                json!({ "code": "invalid_request_parameters",
                        "errors": [{ "code": "email_required", "message": "Email must be a valid email address." }] })
            ),
            ApiErrorKind::InvalidEmail
        );
        assert_eq!(
            kind(
                400,
                json!({ "code": "user_creation_error", "errors": [{ "code": "invalid", "field": "email" }] })
            ),
            ApiErrorKind::InvalidEmail
        );
        assert_eq!(
            kind(
                400,
                json!({ "code": "password_strength_error", "errors": [{ "code": "password_too_short" }] })
            ),
            ApiErrorKind::WeakPassword
        );
        assert_eq!(
            kind(
                400,
                json!({ "code": "password_reset_error", "errors": [{ "code": "password_reset_token_expired" }] })
            ),
            ApiErrorKind::Other
        );
        assert_eq!(
            kind(400, json!({ "code": "user_creation_error", "errors": [] })),
            ApiErrorKind::Other
        );
        assert_eq!(kind(500, json!({ "message": "oops" })), ApiErrorKind::Other);
        assert_eq!(
            ApiErrorKind::of(&workos::Error::Builder("bad".into())),
            ApiErrorKind::Other
        );
    }
}
