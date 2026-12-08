//! [`SignInError`]: a failed sign-in call, mapped from WorkOS's error codes (§6 of
//! `docs/design/custom-signin.md`).
//!
//! On the sign-in routes the visitor causes most WorkOS `4xx` answers (a wrong password, a weak
//! one, a bad code), so they become field errors, not the callback's "WorkOS `4xx` = our bug =
//! `500`". Codes WorkOS doesn't document come from the SDK's `ErrorBodyCode` (OpenAPI).
//!
//! A continuation (`mfa_challenge`, …) is not an error here: [`classify`] returns it first.

use std::fmt;
use std::time::Duration;

use laravel::validation::InvalidInput;
use serde::Deserialize;

use super::config::Messages;
use super::continuation::Continuation;
use crate::error::Error;

/// What a sign-in call was doing, which decides what some codes mean (a `404` is an unknown
/// email on sign-in, but a dead token on a reset).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Action {
    /// A grant that names the user: password, magic code.
    SignIn,
    /// A grant that answers a step with a one-time code: email verification, TOTP, Radar.
    Code,
    /// `create_user`.
    Register,
    /// Sending a code: magic auth, verification resend, starting a reset.
    Send,
    /// `confirm_password_reset`.
    ResetPassword,
    /// Organization selection.
    Organization,
}

/// The organization's allowed sign-in methods, from `organization_authentication_methods_required`.
#[derive(Clone, Debug, Default, PartialEq, Eq, serde::Serialize, Deserialize)]
#[non_exhaustive]
pub struct AuthMethods {
    /// Each method WorkOS lists (`password`, `magic_auth`, `google_oauth`, …) and whether it's on.
    #[serde(flatten)]
    pub methods: std::collections::BTreeMap<String, bool>,
}

/// A failed sign-in call. Converts into a `laravel::Error`: a field error (`422`, or a redirect
/// back with errors) for what the visitor did, or the crate's server-side status for the rest.
#[derive(Debug)]
#[non_exhaustive]
pub enum SignInError {
    /// Wrong email or password, or an unknown email (`invalid_credentials`, a `404` user).
    /// Field `email`, `auth.failed`.
    InvalidCredentials,
    /// The method is off for this environment or organization (`email_password_auth_disabled`,
    /// `auth_method_disabled`, `authentication_method_not_allowed`). Field `email`.
    MethodDisabled,
    /// Sign-up with a taken email (`email_already_in_use`, `email_not_available`). Field `email`.
    EmailTaken,
    /// WorkOS refused the email address. Field `email`.
    InvalidEmail,
    /// The password fails WorkOS's policy: one entry per failed rule, with WorkOS's stable
    /// `code` to translate. Field `password`: each rule's
    /// [`Messages::password_rules`] template, else WorkOS's English message.
    WeakPassword(Vec<FailedPasswordRule>),
    /// A wrong, expired or used one-time code. Field `code`.
    InvalidCode,
    /// Too many wrong codes (`one_time_code_too_many_attempts`): start again. Field `email`.
    TooManyAttempts,
    /// The pending sign-in is gone (`invalid_pending_authentication_token`, or expired here):
    /// start again. Field `email`.
    PendingExpired,
    /// A bad, used or expired reset token (`password_reset_token_not_found`). Field `email`
    /// (`passwords.token`).
    InvalidResetToken,
    /// An organization the pending sign-in didn't offer (`invalid_organization_id`). Field
    /// `organization_id`.
    InvalidOrganization,
    /// Too many calls (`rate_limit_exceeded`, `too_many_requests`, any `429`). Field `email`.
    RateLimited {
        /// WorkOS's `Retry-After`, if it sent one.
        retry_after: Option<Duration>,
    },
    /// Radar (or another policy) refused the sign-in (`policy_denied`), logged with Radar's
    /// `radar_detection_id`. Field `email`, a generic "contact support"; it
    /// [ends](Self::ends_pending) a pending sign-in.
    PolicyDenied,
    /// The email's domain signs in through SSO (`sso_required`). The route redirects through the
    /// first connection; as an error it's a field error on `email`.
    SsoRequired {
        /// The SSO connections WorkOS named.
        connection_ids: Vec<String>,
    },
    /// The organization allows other methods only (`organization_authentication_methods_required`).
    /// Field `email`.
    AuthMethodsRequired {
        /// The allowed methods.
        methods: AuthMethods,
        /// The organization's SSO connections.
        sso_connection_ids: Vec<String>,
    },
    /// A step this crate doesn't support (`email_completion_required`, `radar_sms_challenge`).
    /// Field `email`.
    Unsupported {
        /// WorkOS's code.
        code: String,
    },
    /// Another reset link for the same email within a minute, or WorkOS's own reset limit. Field
    /// `email` (`passwords.throttled`).
    ResetThrottled,
    /// An `invitation_token` WorkOS doesn't know, or an invitation that is no longer pending
    /// (accepted, expired, revoked). Field `email`.
    InvalidInvitation,
    /// The email isn't the one the invitation was sent to. Field `email`.
    InvitationEmailMismatch,
    /// The app's store refused the user ([`Refused`](crate::store::Refused)); the WorkOS session
    /// was revoked. Field `email`, with the store's message.
    Refused(String),
    /// Anything else keeps the crate's status: another `4xx` is our bug (`500`), an outage is a
    /// `502`/`503`/`504`.
    Server(Error),
    /// The framework failed around the WorkOS call (the cache behind a throttle, an event
    /// listener): its own status.
    Framework(laravel::Error),
}

impl fmt::Display for SignInError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidCredentials => f.write_str("invalid credentials"),
            Self::MethodDisabled => f.write_str("this sign-in method is turned off"),
            Self::EmailTaken => f.write_str("the email is taken"),
            Self::InvalidEmail => f.write_str("WorkOS refused the email address"),
            Self::WeakPassword(rules) => {
                let messages: Vec<&str> = rules.iter().map(|rule| rule.message.as_str()).collect();
                write!(f, "weak password: {}", messages.join(" "))
            }
            Self::InvalidCode => f.write_str("the code is invalid or has expired"),
            Self::TooManyAttempts => f.write_str("too many wrong codes"),
            Self::PendingExpired => f.write_str("the pending sign-in expired"),
            Self::InvalidResetToken => f.write_str("the password reset token is invalid"),
            Self::InvalidOrganization => f.write_str("the organization wasn't offered"),
            Self::RateLimited { .. } => f.write_str("rate limited by WorkOS"),
            Self::PolicyDenied => f.write_str("refused by a WorkOS policy (Radar)"),
            Self::SsoRequired { .. } => f.write_str("the email signs in through SSO"),
            Self::AuthMethodsRequired { .. } => {
                f.write_str("the organization requires another sign-in method")
            }
            Self::Unsupported { code } => write!(f, "unsupported WorkOS sign-in step `{code}`"),
            Self::ResetThrottled => f.write_str("too many password reset links"),
            Self::InvalidInvitation => {
                f.write_str("the invitation is invalid or no longer pending")
            }
            Self::InvitationEmailMismatch => {
                f.write_str("the email isn't the one the invitation was sent to")
            }
            Self::Refused(message) => write!(f, "the store refused the user: {message}"),
            Self::Server(error) => error.fmt(f),
            Self::Framework(error) => error.fmt(f),
        }
    }
}

/// A continuation (the next step), or the error. The continuation is checked first, on the SDK
/// error itself: converting it to [`crate::Error`] would drop the body that holds the token.
pub(crate) fn classify(error: workos::Error, action: Action) -> Result<Continuation, SignInError> {
    match Continuation::from_workos(&error) {
        Some(continuation) => Ok(continuation),
        None => Err(SignInError::from_workos(error, action)),
    }
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct Body {
    code: Option<String>,
    error: Option<String>,
    errors: Vec<Entry>,
    connection_ids: Vec<String>,
    sso_connection_ids: Vec<String>,
    auth_methods: Option<AuthMethods>,
    radar_detection_id: Option<String>,
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct Entry {
    code: Option<String>,
    message: Option<String>,
    field: Option<String>,
    minimum_length: Option<u32>,
}

/// A rule of WorkOS's password policy that a password failed, in
/// [`SignInError::WeakPassword`].
///
/// `code` is WorkOS's and stable: `password_too_short` (with
/// [`minimum_length`](Self::minimum_length)) and `password_too_weak` are the ones WorkOS answers
/// today. Translate them with [`Messages::password_rules`], or match on `code` in the app's own
/// handler.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize)]
#[non_exhaustive]
pub struct FailedPasswordRule {
    /// WorkOS's code, such as `password_too_short`. When WorkOS lists no rule, the error's own
    /// code (`password_strength_error`, `password_reset_error`).
    pub code: String,
    /// WorkOS's English message, trimmed.
    pub message: String,
    /// The policy's minimum length, for `password_too_short`.
    pub minimum_length: Option<u32>,
}

impl SignInError {
    /// Maps a WorkOS error from a call doing `action` (§6).
    pub(crate) fn from_workos(error: workos::Error, action: Action) -> Self {
        let workos::Error::Api(api) = &error else {
            return Self::Server(error.into());
        };
        let body: Body = serde_json::from_slice(&api.raw_body).unwrap_or_default();
        let code = body
            .code
            .as_deref()
            .or(body.error.as_deref())
            .or(api.code.as_deref())
            .unwrap_or_default();
        let entry_codes = || body.errors.iter().filter_map(|e| e.code.as_deref());
        // One list of "taken" codes for the crate's calls and the app's own (`ApiErrorKind`).
        if crate::ApiErrorKind::of(&error) == crate::ApiErrorKind::EmailTaken {
            return Self::EmailTaken;
        }
        match code {
            "invalid_credentials" => Self::InvalidCredentials,
            "email_password_auth_disabled"
            | "auth_method_disabled"
            | "authentication_method_not_allowed" => Self::MethodDisabled,
            "invalid_email" => Self::InvalidEmail,
            // `{"code": "invalid_request_parameters", "errors": [{"code": "email_required"}]}`
            "invalid_request_parameters"
                if action == Action::Register && entry_codes().any(|c| c.starts_with("email")) =>
            {
                Self::InvalidEmail
            }
            "password_reset_token_not_found" => Self::InvalidResetToken,
            "invalid_organization_id" => Self::InvalidOrganization,
            "user_creation_error"
                if body
                    .errors
                    .iter()
                    .any(|e| e.field.as_deref() == Some("email")) =>
            {
                Self::InvalidEmail
            }
            "password_strength_error" | "password_reset_error"
                if entry_codes().any(|c| c.contains("token")) =>
            {
                Self::InvalidResetToken
            }
            "password_strength_error" | "password_reset_error" => {
                let rules: Vec<FailedPasswordRule> = body
                    .errors
                    .iter()
                    .filter_map(|entry| {
                        // WorkOS's messages can end in a space ("… not strong enough. ").
                        let message = entry.message.as_deref().map(str::trim).unwrap_or_default();
                        let code = entry.code.as_deref().unwrap_or_default();
                        (!message.is_empty() || !code.is_empty()).then(|| FailedPasswordRule {
                            code: code.to_owned(),
                            message: message.to_owned(),
                            minimum_length: entry.minimum_length,
                        })
                    })
                    .collect();
                if rules.is_empty() {
                    Self::WeakPassword(vec![FailedPasswordRule {
                        code: code.to_owned(),
                        message: api.message.clone(),
                        minimum_length: None,
                    }])
                } else {
                    Self::WeakPassword(rules)
                }
            }
            "invalid_one_time_code" | "one_time_code_expired" | "one_time_code_previously_used" => {
                Self::InvalidCode
            }
            "one_time_code_too_many_attempts" => Self::TooManyAttempts,
            "invalid_pending_authentication_token" => Self::PendingExpired,
            "rate_limit_exceeded" | "too_many_requests" => Self::RateLimited {
                retry_after: api.retry_after,
            },
            "policy_denied" => {
                tracing::warn!(
                    radar_detection_id = body.radar_detection_id.as_deref(),
                    "laravel-rust-workos: WorkOS refused a sign-in (policy_denied)"
                );
                Self::PolicyDenied
            }
            "sso_required" => Self::SsoRequired {
                connection_ids: body.connection_ids,
            },
            "organization_authentication_methods_required" => Self::AuthMethodsRequired {
                methods: body.auth_methods.unwrap_or_default(),
                sso_connection_ids: body.sso_connection_ids,
            },
            "email_completion_required" | "radar_sms_challenge" => {
                tracing::warn!(
                    code,
                    "laravel-rust-workos: WorkOS asked for a sign-in step this crate doesn't support"
                );
                Self::Unsupported {
                    code: code.to_owned(),
                }
            }
            "invalid_grant" if action == Action::ResetPassword => Self::InvalidResetToken,
            "invalid_grant" if action == Action::Code => Self::InvalidCode,
            _ if api.status == 429 => Self::RateLimited {
                retry_after: api.retry_after,
            },
            _ if api.status == 404 && action == Action::SignIn => Self::InvalidCredentials,
            _ if api.status == 404 && action == Action::ResetPassword => Self::InvalidResetToken,
            _ => Self::Server(error.into()),
        }
    }

    /// The field error this is, in `messages`, or `None` for [`SignInError::Server`] and
    /// [`SignInError::Framework`].
    pub fn invalid_input(&self, messages: &Messages) -> Option<InvalidInput> {
        let (field, message) = match self {
            Self::InvalidCredentials => ("email", messages.failed.clone()),
            Self::MethodDisabled => ("email", messages.method_disabled.clone()),
            Self::EmailTaken => ("email", messages.email_taken.clone()),
            Self::InvalidEmail => ("email", messages.email_invalid.clone()),
            Self::WeakPassword(rules) => {
                let mut input = InvalidInput::new();
                for rule in rules {
                    input.add("password", messages.password_rule(rule));
                }
                return Some(input);
            }
            Self::InvalidCode => ("code", messages.code_invalid.clone()),
            Self::TooManyAttempts => ("email", messages.too_many_attempts.clone()),
            Self::PendingExpired => ("email", messages.expired.clone()),
            Self::InvalidResetToken => ("email", messages.reset_token_invalid.clone()),
            Self::InvalidOrganization => ("organization_id", messages.organization_invalid.clone()),
            Self::RateLimited { retry_after } => (
                "email",
                messages.throttle(retry_after.map_or(60, |d| d.as_secs().max(1))),
            ),
            Self::PolicyDenied | Self::Unsupported { .. } => ("email", messages.denied.clone()),
            Self::SsoRequired { .. } | Self::AuthMethodsRequired { .. } => {
                ("email", messages.other_method.clone())
            }
            Self::ResetThrottled => ("email", messages.reset_throttled.clone()),
            Self::InvalidInvitation => ("email", messages.invitation_invalid.clone()),
            Self::InvitationEmailMismatch => ("email", messages.invitation_email.clone()),
            Self::Refused(message) => ("email", message.clone()),
            Self::Server(_) | Self::Framework(_) => return None,
        };
        Some(InvalidInput::new().with(field, message))
    }

    /// Whether the pending sign-in is over and must be forgotten: too many wrong codes, an expired
    /// sign-in, or Radar blocking it at a step ([`PolicyDenied`](Self::PolicyDenied)). The routes
    /// answer these on the login page.
    pub fn ends_pending(&self) -> bool {
        matches!(
            self,
            Self::TooManyAttempts | Self::PendingExpired | Self::PolicyDenied
        )
    }

    /// Converts into a `laravel::Error` with `messages`: a field error, or the server status.
    pub fn into_laravel_with(self, messages: &Messages) -> laravel::Error {
        match self.invalid_input(messages) {
            Some(input) => laravel::Error::from(input),
            None => match self {
                Self::Server(error) => error.into_laravel(),
                Self::Framework(error) => error,
                _ => unreachable!("every other variant is a field error"),
            },
        }
    }
}

/// `?` in a handler: field errors use the configured [`Messages`]
/// ([`SigninConfig::messages`](crate::config::SigninConfig::messages)).
impl From<SignInError> for laravel::Error {
    #[track_caller]
    fn from(error: SignInError) -> Self {
        error.into_laravel_with(&crate::routes::config().signin.messages)
    }
}

impl From<Error> for SignInError {
    fn from(error: Error) -> Self {
        Self::Server(error)
    }
}

impl From<laravel::Error> for SignInError {
    fn from(error: laravel::Error) -> Self {
        Self::Framework(error)
    }
}

#[cfg(test)]
mod tests {
    use bytes::Bytes;
    use serde_json::json;

    use super::*;

    fn api(status: u16, body: serde_json::Value) -> workos::Error {
        let raw = serde_json::to_vec(&body).unwrap();
        let code = body
            .get("code")
            .or_else(|| body.get("error"))
            .and_then(|c| c.as_str())
            .map(str::to_owned);
        workos::Error::Api(Box::new(workos::ApiError {
            status,
            code,
            message: body
                .get("message")
                .and_then(|m| m.as_str())
                .unwrap_or("m")
                .to_owned(),
            request_id: None,
            retry_after: None,
            headers: http::HeaderMap::new(),
            raw_body: Bytes::from(raw),
        }))
    }

    fn map(status: u16, body: serde_json::Value, action: Action) -> SignInError {
        SignInError::from_workos(api(status, body), action)
    }

    fn field_errors(error: &SignInError) -> serde_json::Value {
        serde_json::to_value(error.invalid_input(&Messages::default()).unwrap()).unwrap()
    }

    #[test]
    fn a_continuation_is_classified_before_the_error_mapping() {
        let error = api(
            403,
            json!({ "code": "mfa_challenge", "pending_authentication_token": "t", "authentication_factors": [] }),
        );
        let continuation = classify(error, Action::SignIn).unwrap();
        assert_eq!(continuation.step, super::super::Step::TwoFactor);
        let error = api(400, json!({ "code": "invalid_credentials" }));
        assert!(matches!(
            classify(error, Action::SignIn),
            Err(SignInError::InvalidCredentials)
        ));
    }

    #[test]
    fn wrong_credentials_and_unknown_users_read_the_same() {
        let wrong = map(
            400,
            json!({ "code": "invalid_credentials", "message": "Invalid credentials." }),
            Action::SignIn,
        );
        let unknown = map(
            404,
            json!({ "code": "entity_not_found", "message": "User not found." }),
            Action::SignIn,
        );
        assert_eq!(field_errors(&wrong), field_errors(&unknown));
        assert_eq!(
            field_errors(&wrong),
            json!({ "email": ["These credentials do not match our records."] })
        );
    }

    /// A WorkOS body and status, the action, a check on the mapped error, and its field errors.
    type Case = (
        serde_json::Value,
        u16,
        Action,
        fn(&SignInError) -> bool,
        serde_json::Value,
    );

    #[test]
    fn the_section_6_table() {
        use SignInError as E;
        let cases: Vec<Case> = vec![
            (
                json!({ "code": "email_password_auth_disabled" }),
                400,
                Action::SignIn,
                |e| matches!(e, E::MethodDisabled),
                json!({ "email": ["This sign-in method isn't available."] }),
            ),
            (
                json!({ "code": "email_not_available" }),
                422,
                Action::Register,
                |e| matches!(e, E::EmailTaken),
                json!({ "email": ["The email has already been taken."] }),
            ),
            (
                json!({ "code": "user_creation_error", "errors": [{ "code": "email_already_in_use", "field": "email" }] }),
                422,
                Action::Register,
                |e| matches!(e, E::EmailTaken),
                json!({ "email": ["The email has already been taken."] }),
            ),
            (
                json!({ "code": "user_creation_error", "errors": [{ "code": "invalid", "field": "email" }] }),
                422,
                Action::Register,
                |e| matches!(e, E::InvalidEmail),
                json!({ "email": ["The email field must be a valid email address."] }),
            ),
            // The C0 spike's bodies, verbatim apart from IDs.
            (
                json!({ "message": "Could not create user.", "code": "user_creation_error",
                        "errors": [{ "code": "email_not_available", "message": "This email is not available." }] }),
                400,
                Action::Register,
                |e| matches!(e, E::EmailTaken),
                json!({ "email": ["The email has already been taken."] }),
            ),
            (
                json!({ "code": "invalid_request_parameters", "message": "Validation failed",
                        "errors": [{ "code": "email_required", "message": "Email must be a valid email address." }] }),
                422,
                Action::Register,
                |e| matches!(e, E::InvalidEmail),
                json!({ "email": ["The email field must be a valid email address."] }),
            ),
            (
                json!({ "error": "authentication_method_not_allowed", "error_description": "Magic Auth is disabled." }),
                400,
                Action::Send,
                |e| matches!(e, E::MethodDisabled),
                json!({ "email": ["This sign-in method isn't available."] }),
            ),
            (
                json!({ "message": "Could not locate user with provided token: 'x'", "code": "password_reset_token_not_found" }),
                404,
                Action::ResetPassword,
                |e| matches!(e, E::InvalidResetToken),
                json!({ "email": ["This password reset token is invalid."] }),
            ),
            (
                json!({ "code": "invalid_organization_id", "message": "The organization_id 'org_x' is invalid and may no longer exist." }),
                400,
                Action::Organization,
                |e| matches!(e, E::InvalidOrganization),
                json!({ "organization_id": ["The selected organization is invalid."] }),
            ),
            (
                json!({ "code": "too_many_requests", "message": "Rate limit exceeded." }),
                429,
                Action::Send,
                |e| matches!(e, E::RateLimited { .. }),
                json!({ "email": ["Too many login attempts. Please try again in 60 seconds."] }),
            ),
            (
                json!({ "error": "sso_required", "email": "ada@example.com",
                        "error_description": "User must authenticate using one of the matching connections.",
                        "connection_ids": ["conn_1"] }),
                400,
                Action::SignIn,
                |e| matches!(e, E::SsoRequired { connection_ids } if connection_ids == &["conn_1"]),
                json!({ "email": ["Your organization requires a different sign-in method."] }),
            ),
            (
                json!({ "code": "password_strength_error", "errors": [
                    { "code": "password_too_short", "message": "Password must be at least 10 characters." },
                    { "code": "password_too_weak", "message": "Password is too weak." },
                ] }),
                422,
                Action::Register,
                |e| matches!(e, E::WeakPassword(rules) if rules.len() == 2 && rules[0].code == "password_too_short"),
                json!({ "password": ["Password must be at least 10 characters.", "Password is too weak."] }),
            ),
            (
                json!({ "code": "invalid_one_time_code" }),
                400,
                Action::Code,
                |e| matches!(e, E::InvalidCode),
                json!({ "code": ["The code is invalid or has expired."] }),
            ),
            (
                json!({ "code": "one_time_code_expired" }),
                400,
                Action::Code,
                |e| matches!(e, E::InvalidCode),
                json!({ "code": ["The code is invalid or has expired."] }),
            ),
            (
                json!({ "code": "one_time_code_too_many_attempts" }),
                400,
                Action::Code,
                |e| matches!(e, E::TooManyAttempts) && e.ends_pending(),
                json!({ "email": ["Too many attempts. Please start again."] }),
            ),
            (
                json!({ "code": "invalid_pending_authentication_token" }),
                400,
                Action::Code,
                |e| matches!(e, E::PendingExpired) && e.ends_pending(),
                json!({ "email": ["Your sign-in expired. Please start again."] }),
            ),
            (
                json!({ "error": "invalid_grant", "error_description": "token expired" }),
                400,
                Action::ResetPassword,
                |e| matches!(e, E::InvalidResetToken),
                json!({ "email": ["This password reset token is invalid."] }),
            ),
            (
                json!({ "code": "entity_not_found" }),
                404,
                Action::ResetPassword,
                |e| matches!(e, E::InvalidResetToken),
                json!({ "email": ["This password reset token is invalid."] }),
            ),
            (
                json!({ "code": "rate_limit_exceeded" }),
                429,
                Action::SignIn,
                |e| matches!(e, E::RateLimited { .. }),
                json!({ "email": ["Too many login attempts. Please try again in 60 seconds."] }),
            ),
            (
                json!({ "code": "policy_denied", "radar_detection_id": "rd_1" }),
                403,
                Action::Code,
                |e| matches!(e, E::PolicyDenied) && e.ends_pending(),
                json!({ "email": ["We couldn't sign you in. Please contact support."] }),
            ),
            (
                json!({ "code": "sso_required", "connection_ids": ["conn_1"] }),
                403,
                Action::SignIn,
                |e| matches!(e, E::SsoRequired { connection_ids } if connection_ids == &["conn_1"]),
                json!({ "email": ["Your organization requires a different sign-in method."] }),
            ),
            (
                json!({ "code": "organization_authentication_methods_required",
                        "sso_connection_ids": ["conn_2"],
                        "auth_methods": { "password": false, "google_oauth": true } }),
                403,
                Action::SignIn,
                |e| {
                    matches!(e, E::AuthMethodsRequired { methods, sso_connection_ids }
                    if methods.methods.get("google_oauth") == Some(&true) && sso_connection_ids == &["conn_2"])
                },
                json!({ "email": ["Your organization requires a different sign-in method."] }),
            ),
            (
                json!({ "code": "email_completion_required", "email_completion_token": "t" }),
                403,
                Action::SignIn,
                |e| matches!(e, E::Unsupported { code } if code == "email_completion_required"),
                json!({ "email": ["We couldn't sign you in. Please contact support."] }),
            ),
        ];
        for (body, status, action, check, expected) in cases {
            let error = map(status, body.clone(), action);
            assert!(check(&error), "{body} → {error:?}");
            assert_eq!(field_errors(&error), expected, "{body}");
        }
    }

    #[test]
    fn other_4xx_and_outages_keep_the_server_status() {
        let bad_key = map(401, json!({ "code": "unauthorized" }), Action::SignIn);
        assert!(bad_key.invalid_input(&Messages::default()).is_none());
        assert_eq!(
            bad_key.into_laravel_with(&Messages::default()).status(),
            500
        );
        let ip = map(
            422,
            json!({ "code": "ip_address_required" }),
            Action::SignIn,
        );
        assert_eq!(ip.into_laravel_with(&Messages::default()).status(), 500);
        let outage = map(503, json!({ "message": "down" }), Action::SignIn);
        assert_eq!(outage.into_laravel_with(&Messages::default()).status(), 502);
        let network = SignInError::from_workos(
            workos::Error::Network(workos::transport::TransportError::timeout("slow")),
            Action::SignIn,
        );
        assert_eq!(
            network.into_laravel_with(&Messages::default()).status(),
            504
        );
        // A 404 off the sign-in and reset calls is ours.
        let missing = map(404, json!({ "code": "entity_not_found" }), Action::Send);
        assert!(matches!(missing, SignInError::Server(_)));
    }

    #[test]
    fn invitation_and_refusal_errors_are_email_field_errors() {
        assert_eq!(
            field_errors(&SignInError::InvalidInvitation),
            json!({ "email": ["This invitation is invalid or has expired."] })
        );
        assert_eq!(
            field_errors(&SignInError::InvitationEmailMismatch),
            json!({ "email": ["The email must be the one the invitation was sent to."] })
        );
        assert_eq!(
            field_errors(&SignInError::Refused("Convite necessário.".into())),
            json!({ "email": ["Convite necessário."] })
        );
    }

    #[test]
    fn a_field_error_is_a_422_with_messages_from_the_config() {
        let messages = Messages {
            failed: "Credenciais inválidas.".into(),
            ..Messages::default()
        };
        let error = SignInError::InvalidCredentials.into_laravel_with(&messages);
        assert_eq!(error.status(), 422);
        let input = error.downcast_ref::<InvalidInput>().unwrap();
        assert_eq!(input.errors()["email"], ["Credenciais inválidas."]);
    }
}
