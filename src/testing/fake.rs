use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::{Arc, Mutex, MutexGuard};

use async_trait::async_trait;
use http::{Method, StatusCode};
use serde_json::{Value, json};
use workos::transport::{
    HttpRequest, HttpResponse, HttpTransport, SharedTransport, TransportError,
};

use super::mint::TokenBuilder;

mod mfa;
mod orgs;
mod radar;
mod signin;
mod users;
pub use self::orgs::Continue;
pub use self::users::ImportedPasswordHash;
use crate::client::Workos;
use crate::config::WorkosConfig;
use crate::session::TokenSet;
use crate::store::Profile;

#[cfg(feature = "signin")]
mod reset;
#[cfg(feature = "signin")]
pub use self::reset::PasswordResetLink;

/// The API key the fake's own [`Workos`] uses when the config has none.
const FAKE_API_KEY: &str = "sk_test_fake";

/// The redirect URL the fake's own [`Workos`] uses when the config has none.
const FAKE_REDIRECT_URL: &str = "http://localhost/workos/callback";

/// What the next refresh-token grant does.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub enum Outcome {
    /// New access and refresh tokens (rotation), the default.
    #[default]
    Ok,
    /// `401 invalid_grant` (revoked or already used).
    InvalidGrant,
    /// A `500` from WorkOS.
    ServerError,
    /// The call times out (a transport error, no response).
    Timeout,
}

/// One request the fake received.
#[derive(Clone, Debug)]
#[non_exhaustive]
pub struct RecordedRequest {
    /// The method.
    pub method: http::Method,
    /// The path, such as `/user_management/authenticate`.
    pub path: String,
    /// The body, if any. A body that isn't JSON is kept as a JSON string.
    pub body: Option<serde_json::Value>,
}

/// An in-process WorkOS: an [`HttpTransport`] that serves JWKS, `authenticate` (code and refresh
/// grants), users, events and session revocation, and records every request. Needs no app
/// context, so unit tests run on plain tokio. Clones share state.
///
/// Routes (the host is ignored):
///
/// | Route | Response |
/// | --- | --- |
/// | `GET /sso/jwks/{client_id}` | [`keys::jwks`](super::keys::jwks); only for the fake's client ID |
/// | `POST /user_management/authenticate`, `authorization_code` | the user whose ID equals the code, else the first [`user`](Self::user); fresh tokens. `400 invalid_grant` without users |
/// | `POST /user_management/authenticate`, `refresh_token` | the next queued [`Outcome`] (default `Ok`): rotated tokens with the same claims (and the token's impersonator in the response), after [`refresh_latency`](Self::refresh_latency) if set; `Timeout` is a transport timeout. A refresh token works once; reusing it is `401 invalid_grant` |
/// | `GET /user_management/users/{id}` | the user, or `404` |
/// | `DELETE /user_management/users/{id}` | removes the user; `204`, or `404` |
/// | `GET /events` | an empty list |
/// | `POST /user_management/authenticate`, `organization-selection` | see [`organizations`](Self::organizations) |
/// | `POST /user_management/sessions/revoke` | `204`, or the next queued [`next_revoke`](Self::next_revoke) failure |
/// | `POST /user_management/authenticate`, `password` | the user with that email (any case) and the password set with [`user_with_password`](Self::user_with_password), a create, an update or a reset (a `bcrypt` `password_hash` from a create is checked; other hash types never match); `403 email_verification_required` for an [unverified](crate::store::Profile::unverified) one (its pending token works with the email-verification grant); the user's [`organizations`](Self::organizations) as for a code exchange, or a queued [`next_password_grant`](Self::next_password_grant); `400 invalid_credentials` for an unknown email, a user without a password, or a wrong one, like WorkOS |
/// | `POST /user_management/magic_auth` | a code ([`next_code`](Self::next_code), else `123456`) and a `radar_auth_attempt_id`; for an unknown email it first creates the user, unverified, as WorkOS does while sign-up is on |
/// | `POST /user_management/authenticate`, magic-auth and email-verification grants | the right code signs in; the magic grant verifies an [`unverified`](crate::store::Profile::unverified) user's email, as on WorkOS, and answers `404 entity_not_found` for an email without a user. 3 wrong codes are allowed, then `one_time_code_too_many_attempts` until a new code; a used code is `one_time_code_previously_used` |
/// | `GET /user_management/email_verification/{id}` | the verification, with its `user_id` and code |
/// | `POST /user_management/users/{id}/email_verification/send` | a new verification (new ID, new code) the same pending token accepts; the old ID still reads its old code |
/// | `POST /user_management/password_reset` (`signin`) | `201` with a token for a known email (see `last_password_reset`), `404 entity_not_found` for an unknown one |
/// | `POST /user_management/password_reset/confirm` (`signin`) | the user, the new password set for the password grant, its email verified and every session ended (their refresh tokens answer `400 invalid_grant`); a token works once, else `404 password_reset_token_not_found`; the password `"weak"` is `400 password_reset_error` |
/// | `POST /user_management/users/{id}/auth_factors`, `POST /auth/factors/{id}/challenge` | a TOTP factor (with its QR code and a challenge; see [`totp_factors`](Self::totp_factors)), a challenge |
/// | `POST /user_management/authenticate`, mfa-totp grant | for a pending token from [`Continue::TwoFactor`] or [`Continue::TwoFactorEnrol`] and one of its user's challenges: `123456` signs in (through the user's [`organizations`](Self::organizations)); 3 wrong codes are allowed, then `one_time_code_too_many_attempts` |
/// | `POST /user_management/authenticate`, radar-email-challenge grant | for a pending token and challenge from [`Continue::Radar`]: the emailed code ([`last_radar_code`](Self::last_radar_code)) signs in (through the user's [`organizations`](Self::organizations)); 3 wrong codes are allowed, then `one_time_code_too_many_attempts` |
/// | `POST /user_management/users` | a new user (`email_verified` as sent) with `radar_auth_attempt_id`, and its `password`, or its `password_hash` and `password_hash_type` (see [`password_of`](Self::password_of), [`password_hash_of`](Self::password_hash_of)); `400 user_creation_error` (`email_not_available`) for a taken email, `422 invalid_request_parameters` for one without `@`, `400 password_strength_error` for the password `"weak"` |
/// | `GET /user_management/users?email=` | the users with that email (any case) |
/// | `PUT /user_management/users/{id}` | sets the password or `password_hash` (`"weak"` is refused as above), names and `email_verified` |
/// | `GET /user_management/invitations/by_token/{token}` | an invitation from [`invite`](Self::invite) or [`invite_to`](Self::invite_to) (`pending`, then `accepted`), or `404` |
/// | a password or magic-auth grant with `invitation_token` | accepts the invitation: its membership and role (the token's `org_id` and `role` claims), and a verified email unless [`stale_invitations`](Self::stale_invitations) |
/// | anything else | `404` |
///
/// [`reply_once`](Self::reply_once) answers the next request to a path with any status and body.
#[derive(Clone, Debug)]
pub struct FakeWorkos {
    inner: Arc<Mutex<State>>,
}

#[derive(Debug, Default)]
struct State {
    client_id: String,
    users: Vec<Profile>,
    refreshes: VecDeque<Outcome>,
    /// What the next session revocations answer.
    revokes: VecDeque<Outcome>,
    /// How long refresh-token grants take to answer.
    refresh_latency: Option<std::time::Duration>,
    requests: Vec<RecordedRequest>,
    /// Refresh tokens the fake issued and not yet used, with the claims to mint on rotation.
    sessions: HashMap<String, TokenBuilder>,
    /// Refresh tokens already used (single use, like WorkOS's).
    used: HashSet<String>,
    /// Refresh tokens of sessions that ended (a password reset ends every session of its user).
    revoked: HashSet<String>,
    /// Password reset tokens issued.
    #[cfg(feature = "signin")]
    resets: Vec<reset::Reset>,
    /// Counter for unique session IDs and refresh tokens.
    issued: u64,
    /// Magic codes, email verifications and pending sign-ins.
    codes: signin::Codes,
    /// Organizations, and the continuations a code exchange or a selection answers with.
    orgs: orgs::Orgs,
    /// Passwords (or imported hashes) by WorkOS user ID, for the password grant.
    passwords: HashMap<String, users::Credential>,
    /// TOTP factors and challenges.
    mfa: mfa::Mfa,
    /// Invitations, and their memberships' roles.
    invites: users::Invites,
    /// Radar email challenges.
    radar: radar::Radar,
    /// The query string of the request being routed (`GET /user_management/users?email=`).
    query: String,
}

impl FakeWorkos {
    /// A fake for `client_id`, serving the test JWKS.
    pub fn new(client_id: impl Into<String>) -> Self {
        Self {
            inner: Arc::new(Mutex::new(State {
                client_id: client_id.into(),
                ..State::default()
            })),
        }
    }

    /// The fake that [`TestWorkos::install`](super::TestWorkos::install) put in the running app,
    /// for a test body: `FakeWorkos::current().await.issue(..)`.
    ///
    /// # Panics
    ///
    /// Outside an application context (use `#[laravel::test]`), or in an app without
    /// `TestWorkos::install`.
    pub async fn current() -> Self {
        match laravel::resolve::<Self>().await {
            Ok(fake) => Self::clone(&fake),
            Err(error) => panic!(
                "`FakeWorkos::current()` needs a running app that `TestWorkos::install` set up: {error}"
            ),
        }
    }

    /// Adds a user that `GET /user_management/users/{id}` and the code exchange return.
    #[must_use]
    pub fn user(self, profile: Profile) -> Self {
        {
            let mut state = self.state();
            state
                .users
                .retain(|user| user.workos_id != profile.workos_id);
            state.users.push(profile);
        }
        self
    }

    /// Adds a user, like [`user`](Self::user), who signs in with `password` through the password
    /// grant (`POST {prefix}/login` with the `signin` feature).
    #[must_use]
    pub fn user_with_password(self, profile: Profile, password: impl Into<String>) -> Self {
        let workos_id = profile.workos_id.clone();
        let fake = self.user(profile);
        fake.state()
            .passwords
            .insert(workos_id, users::Credential::Plain(password.into()));
        fake
    }

    /// Queues the outcome of the next refresh-token grant.
    pub fn next_refresh(&self, outcome: Outcome) {
        self.state().refreshes.push_back(outcome);
    }

    /// Queues the outcome of the next `POST /user_management/sessions/revoke`: `Ok` is a `204`,
    /// anything else a `500` from WorkOS.
    pub fn next_revoke(&self, outcome: Outcome) {
        self.state().revokes.push_back(outcome);
    }

    /// Makes every refresh-token grant wait `latency` before answering, so concurrent refreshes
    /// overlap (single-flight tests). Needs a Tokio runtime with the time driver.
    #[must_use]
    pub fn refresh_latency(self, latency: std::time::Duration) -> Self {
        self.state().refresh_latency = Some(latency);
        self
    }

    /// Mints a token set for `token` that the fake knows: a refresh grant with its refresh token
    /// rotates it and mints a new access token with the same claims (and a fresh `exp`).
    pub fn issue(&self, token: TokenBuilder) -> TokenSet {
        self.state().issue(token)
    }

    /// The client ID the fake serves the JWKS for.
    pub fn client_id(&self) -> String {
        self.state().client_id.clone()
    }

    /// Every request so far.
    pub fn requests(&self) -> Vec<RecordedRequest> {
        self.state().requests.clone()
    }

    /// How many requests hit `path`.
    pub fn count(&self, method: http::Method, path: &str) -> usize {
        self.state()
            .requests
            .iter()
            .filter(|request| request.method == method && request.path == path)
            .count()
    }

    /// Panics unless a request hit `path`.
    #[track_caller]
    pub fn assert_called(&self, method: http::Method, path: &str) {
        if self.count(method.clone(), path) == 0 {
            let seen: Vec<String> = self
                .requests()
                .iter()
                .map(|request| format!("{} {}", request.method, request.path))
                .collect();
            panic!("expected a `{method} {path}` request to FakeWorkos; it received {seen:?}");
        }
    }

    /// Panics if a request hit `path`, the opposite of [`assert_called`](Self::assert_called).
    #[track_caller]
    pub fn assert_not_called(&self, method: http::Method, path: &str) {
        let count = self.count(method.clone(), path);
        if count > 0 {
            let bodies: Vec<Option<Value>> = self
                .requests()
                .into_iter()
                .filter(|request| request.method == method && request.path == path)
                .map(|request| request.body)
                .collect();
            panic!(
                "expected no `{method} {path}` request to FakeWorkos; it received {count}: {bodies:?}"
            );
        }
    }

    /// The fake as a shared transport.
    pub fn transport(&self) -> SharedTransport {
        Arc::new(self.clone())
    }

    /// A [`Workos`] service over the fake, for the fake's client ID.
    ///
    /// Uses `config` for the base URL, API key and redirect URL (placeholders for unset ones); the
    /// client ID is always the fake's, so the JWKS path matches.
    pub fn workos(&self, config: &WorkosConfig) -> crate::Result<Workos> {
        let mut config = config.clone();
        config.client_id = self.client_id();
        if config.api_key.is_empty() {
            FAKE_API_KEY.clone_into(&mut config.api_key);
        }
        if config.redirect_url.is_empty() {
            FAKE_REDIRECT_URL.clone_into(&mut config.redirect_url);
        }
        Workos::with_transport(&config, self.transport())
    }

    fn state(&self) -> MutexGuard<'_, State> {
        // A panicking test holding the lock must not poison every later assertion.
        self.inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

#[async_trait]
impl HttpTransport for FakeWorkos {
    async fn execute(&self, req: HttpRequest) -> Result<HttpResponse, TransportError> {
        let parsed = url::Url::parse(&req.url).ok();
        let path = parsed
            .as_ref()
            .map_or_else(|| req.url.clone(), |url| url.path().to_owned());
        let query = parsed
            .as_ref()
            .and_then(|url| url.query())
            .unwrap_or_default()
            .to_owned();
        let body = req
            .body
            .as_ref()
            .filter(|body| !body.is_empty())
            .map(|body| {
                serde_json::from_slice(body)
                    .unwrap_or_else(|_| Value::String(String::from_utf8_lossy(body).into_owned()))
            });

        let latency = {
            let mut state = self.state();
            state.requests.push(RecordedRequest {
                method: req.method.clone(),
                path: path.clone(),
                body: body.clone(),
            });
            state.query = query;
            let refresh_grant = is_refresh_grant(&path, body.as_ref());
            state.refresh_latency.filter(|_| refresh_grant)
        };
        if let Some(latency) = latency {
            tokio::time::sleep(latency).await;
        }
        let timeout = {
            let mut state = self.state();
            let next = state.refreshes.front() == Some(&Outcome::Timeout)
                && is_refresh_grant(&path, body.as_ref());
            if next {
                state.refreshes.pop_front();
            }
            next
        };
        if timeout {
            return Err(TransportError::timeout("FakeWorkos: the refresh timed out"));
        }
        let (status, body) = self.state().route(&req.method, &path, body.as_ref());
        Ok(response(status, body))
    }
}

impl State {
    fn route(&mut self, method: &Method, path: &str, body: Option<&Value>) -> (StatusCode, Value) {
        if let Some(reply) = signin::reply(self, method, path) {
            return reply;
        }
        let segments: Vec<&str> = path.trim_matches('/').split('/').collect();
        match (method, segments.as_slice()) {
            (&Method::GET, ["sso", "jwks", client]) if *client == self.client_id => {
                (StatusCode::OK, super::keys::jwks())
            }
            (&Method::POST, ["user_management", "authenticate"]) => self.authenticate(body),
            (&Method::GET, ["user_management", "users", id]) => {
                match self.users.iter().find(|user| user.workos_id == *id) {
                    Some(user) => (StatusCode::OK, user_json(user)),
                    None => not_found("User"),
                }
            }
            (&Method::DELETE, ["user_management", "users", id]) => {
                let before = self.users.len();
                self.users.retain(|user| user.workos_id != *id);
                if self.users.len() < before {
                    (StatusCode::NO_CONTENT, Value::Null)
                } else {
                    not_found("User")
                }
            }
            (&Method::GET, ["events"]) => (
                StatusCode::OK,
                json!({ "object": "list", "data": [], "list_metadata": {} }),
            ),
            (&Method::POST, ["user_management", "sessions", "revoke"]) => {
                match self.revokes.pop_front().unwrap_or_default() {
                    Outcome::Ok => (StatusCode::NO_CONTENT, Value::Null),
                    _ => (
                        StatusCode::INTERNAL_SERVER_ERROR,
                        json!({ "message": "Internal Server Error" }),
                    ),
                }
            }
            #[cfg(feature = "signin")]
            (&Method::POST, ["user_management", "password_reset"]) => {
                self.create_password_reset(body)
            }
            #[cfg(feature = "signin")]
            (&Method::POST, ["user_management", "password_reset", "confirm"]) => {
                self.confirm_password_reset(body)
            }
            _ => signin::route(self, method, &segments, body)
                .or_else(|| mfa::route(self, method, &segments, body))
                .or_else(|| users::route(self, method, &segments, body))
                .unwrap_or_else(|| (
                StatusCode::NOT_FOUND,
                json!({ "code": "not_found", "message": format!("FakeWorkos has no route for {method} {path}") }),
            )),
        }
    }

    fn authenticate(&mut self, body: Option<&Value>) -> (StatusCode, Value) {
        if let Some(answer) = orgs::authenticate(self, body) {
            return answer;
        }
        let field = |key: &str| body.and_then(|b| b.get(key)).and_then(Value::as_str);
        match field("grant_type") {
            Some("authorization_code") => {
                let code = field("code").unwrap_or_default();
                let user = self
                    .users
                    .iter()
                    .find(|user| user.workos_id == code)
                    .or_else(|| self.users.first())
                    .cloned();
                let Some(user) = user else {
                    return invalid_grant(StatusCode::BAD_REQUEST, "no user for this code");
                };
                let token = TokenBuilder::new(user.workos_id.clone());
                self.grant(token)
            }
            Some("refresh_token") => {
                let refresh_token = field("refresh_token").unwrap_or_default().to_owned();
                match self.refreshes.pop_front().unwrap_or_default() {
                    Outcome::InvalidGrant => {
                        invalid_grant(StatusCode::UNAUTHORIZED, "refresh token revoked")
                    }
                    Outcome::ServerError => (
                        StatusCode::INTERNAL_SERVER_ERROR,
                        json!({ "message": "Internal Server Error" }),
                    ),
                    // Answered in `execute`, before routing.
                    Outcome::Timeout => unreachable!("a timeout has no response"),
                    Outcome::Ok => self.rotate(&refresh_token, field("organization_id")),
                }
            }
            grant => signin::authenticate(self, grant.unwrap_or_default(), body)
                .or_else(|| mfa::authenticate(self, grant.unwrap_or_default(), body))
                .or_else(|| radar::authenticate(self, grant.unwrap_or_default(), body))
                .unwrap_or_else(|| (
                StatusCode::BAD_REQUEST,
                json!({ "error": "unsupported_grant_type", "error_description": "FakeWorkos doesn't serve this grant" }),
            )),
        }
    }

    fn rotate(&mut self, refresh_token: &str, org: Option<&str>) -> (StatusCode, Value) {
        if self.revoked.contains(refresh_token) {
            // WorkOS's answer after a password reset (C0 spike).
            return invalid_grant(StatusCode::BAD_REQUEST, "Session has already ended.");
        }
        if refresh_token.is_empty() || !self.used.insert(refresh_token.to_owned()) {
            return invalid_grant(StatusCode::UNAUTHORIZED, "refresh token already used");
        }
        // A refresh token the fake never issued (a hand-built `TokenSet`) refreshes as the first
        // user, or `user_test` (the `MemberBuilder` default).
        let mut token = self.sessions.remove(refresh_token).unwrap_or_else(|| {
            let sub = self
                .users
                .first()
                .map_or_else(|| "user_test".to_owned(), |user| user.workos_id.clone());
            TokenBuilder::new(sub)
        });
        if let Some(org) = org {
            token = token.org(org);
        }
        self.grant(token)
    }

    /// A `200` authenticate response for `token`, with a fresh `exp`.
    fn grant(&mut self, token: TokenBuilder) -> (StatusCode, Value) {
        let token = users::with_role(self, token);
        let user = self.user_for(&token.claims().sub);
        let org = token.claims().org_id.clone();
        let impersonator = token.claims().impersonator.clone();
        let tokens = self.issue(token.expires_in(std::time::Duration::from_secs(300)));
        let mut body = json!({
            "user": user,
            "access_token": tokens.access_token.expose(),
            "refresh_token": tokens.refresh_token.expose(),
            "authentication_method": "Password",
        });
        if let Some(org) = org {
            body["organization_id"] = org.into();
        }
        if let Some(impersonator) = impersonator {
            body["impersonator"] = json!({
                "email": impersonator.email,
                "reason": impersonator.reason,
            });
        }
        (StatusCode::OK, body)
    }

    fn issue(&mut self, token: TokenBuilder) -> TokenSet {
        self.issued += 1;
        let refresh_token = format!("refresh_fake_{}", self.issued);
        let token = token.claim("client_id", self.client_id.clone());
        let access_token = token.clone().build();
        self.sessions.insert(refresh_token.clone(), token);
        TokenSet::new(access_token, refresh_token)
    }

    /// The registered user with WorkOS ID `sub`, or a placeholder for it.
    fn user_for(&self, sub: &str) -> Value {
        self.users
            .iter()
            .find(|user| user.workos_id == sub)
            .map_or_else(
                || {
                    json!({
                        "object": "user",
                        "id": sub,
                        "email": format!("{sub}@example.test"),
                        "email_verified": true,
                        "created_at": TIMESTAMP,
                        "updated_at": TIMESTAMP,
                    })
                },
                user_json,
            )
    }
}

/// Whether the request is a refresh-token grant.
fn is_refresh_grant(path: &str, body: Option<&Value>) -> bool {
    path == "/user_management/authenticate"
        && body
            .and_then(|body| body.get("grant_type"))
            .and_then(Value::as_str)
            == Some("refresh_token")
}

/// `created_at` for users the fake makes up.
const TIMESTAMP: &str = "2026-01-01T00:00:00.000Z";

/// A WorkOS `User` object for `profile`.
fn user_json(profile: &Profile) -> Value {
    json!({
        "object": "user",
        "id": profile.workos_id,
        "email": profile.email,
        "email_verified": profile.email_verified,
        "first_name": profile.first_name,
        "last_name": profile.last_name,
        "profile_picture_url": profile.avatar_url,
        "created_at": TIMESTAMP,
        "updated_at": profile.updated_at,
    })
}

fn invalid_grant(status: StatusCode, description: &str) -> (StatusCode, Value) {
    (
        status,
        json!({ "error": "invalid_grant", "error_description": description }),
    )
}

/// The `errors[]` WorkOS answers a weak password with (live run, 2026-12-08), trailing space
/// included.
fn weak_password_rules() -> Value {
    json!([
        {
            "code": "password_too_short",
            "message": "The provided password does not meet the minimum length requirements. Please try a password with 10 or more characters.",
            "minimum_length": 10,
        },
        {
            "code": "password_too_weak",
            "message": "The provided password is not strong enough. ",
            "warning": "",
            "suggestions": ["Add more words that are less common."],
        },
    ])
}

fn not_found(entity: &str) -> (StatusCode, Value) {
    (
        StatusCode::NOT_FOUND,
        json!({ "code": "entity_not_found", "message": format!("{entity} not found.") }),
    )
}

fn response(status: StatusCode, body: Value) -> HttpResponse {
    let mut headers = http::HeaderMap::new();
    let body = if body.is_null() {
        bytes::Bytes::new()
    } else {
        headers.insert(
            http::header::CONTENT_TYPE,
            http::HeaderValue::from_static("application/json"),
        );
        bytes::Bytes::from(serde_json::to_vec(&body).expect("JSON serializes"))
    };
    HttpResponse {
        status,
        headers,
        body,
    }
}
