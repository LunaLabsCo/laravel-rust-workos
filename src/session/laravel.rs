//! session-laravel: the WorkOS tokens live in the Laravel session.
//!
//! [`WorkosSession<S>`] is appended to the `web` group after `StartSession`; web-group middleware
//! runs before a route's `Authenticate` (U0 spike, point 3). On every request:
//!
//! 1. A member already preset (a test's `acting_as(&member)`) → copy its user to the session
//!    guard's `RequestUser<S::User>` if that isn't set, so `Authenticate` sees it, then pass
//!    through without verifying (U0 point 5; PHP's `actingAs` works on `auth` routes too).
//! 2. Our own login and callback routes, and requests without tokens in the session → pass
//!    through (a guest, or a user who didn't sign in with WorkOS). PHP's middleware is opt-in per
//!    route and logs out when the tokens are missing; ours runs on the whole `web` group, so it
//!    can't.
//! 3. Verify the access token ([`Verifier`]).
//! 4. Expired, or rejected for a reason a refresh can fix (a bad signature, an unknown `kid`, a
//!    JWKS outage: PHP's `ensureAccessTokenIsValid` refreshes whenever the token doesn't decode)
//!    → refresh once, single-flight per refresh token ([`Refresher`]); verify the new token, write
//!    the new tokens back, and dispatch [`SessionRefreshed`] (once per WorkOS call).
//! 5. Rejected for good ([`Verifier::is_final_rejection`]: an impersonator mismatch, an agent or
//!    widget token), or the refresh failed (Q15, PHP behaviour) → log out with `logout_user`
//!    (which invalidates the session, dropping the tokens), dispatch [`SessionInvalidated`], and
//!    redirect to `/` like PHP's `ValidateSessionWithWorkOS`; a request that expects JSON gets the
//!    framework's `401` instead.
//!
//!    With `WORKOS_REFRESH_OUTAGE=keep`, a refresh that failed because WorkOS is down (`5xx`,
//!    `429`, timeout, connection failure) instead keeps the session and its tokens and answers
//!    `503`; the next request tries again. A rejected refresh token still logs out.
//! 6. Valid → load the session user with `request.user::<S::User>()` and
//!    `RequestUser::insert(.., Member::new(user, claims))`. Tokens without a session user (the
//!    store lost the user) leave the request a guest; the tokens stay, so our logout route can
//!    still end the WorkOS session.
//!
//! A guest has no member, and `request.authorize::<Member<U>, _, _>(..)` fails before any ability
//! runs, because no guard serves `Member<U>`. The middleware turns that `500` into the `403` a
//! guest gets from any other ability (the error is still logged by the framework's error handler,
//! which runs first). Routes outside the `web` group don't get this.
//!
//! The framework's erased request user survives a same-request logout: after step 5,
//! `request.authenticated()` is still `true` for the rest of that request (it only affects
//! `Throttle` keys and `current_password`).

use std::any::type_name;
use std::future::Future;
use std::marker::PhantomData;
use std::pin::Pin;

use laravel::auth::{Auth, Authenticatable};
use laravel::axum::http::request::Parts;
use laravel::http::{IntoResponse, Middleware, Next, Redirect, Request, Response, StatusCode};
use laravel::session::Session;
use laravel_http::auth::RequestUser;

use crate::claims::Claims;
use crate::error::{Error, Reason};
use crate::events::{SessionInvalidated, SessionRefreshed, UserRegistered};
use crate::member::Member;
use crate::refresh::Refresher;
use crate::session::{SESSION_KEY, TokenSet};
use crate::store::{Profile, UserStore};
use crate::verify::Verifier;

/// The session middleware for store `S`. The provider appends it to the `web` group.
pub struct WorkosSession<S>(PhantomData<fn() -> S>);

impl<S> WorkosSession<S> {
    /// The middleware.
    pub fn new() -> Self {
        Self(PhantomData)
    }
}

impl<S> Default for WorkosSession<S> {
    fn default() -> Self {
        Self::new()
    }
}

impl<S> Clone for WorkosSession<S> {
    fn clone(&self) -> Self {
        Self::new()
    }
}

impl<S: UserStore> Middleware for WorkosSession<S> {
    async fn handle(&self, mut request: Request, next: Next) -> laravel::Result<Response> {
        if mirror_preset_member::<S::User>(&mut request).await? {
            return Ok(next.run(request).await);
        }
        let session = request.extension::<Session>().cloned();
        let tokens = session
            .as_ref()
            .filter(|_| !is_login_flow(&request))
            .and_then(|session| session.get::<TokenSet>(SESSION_KEY));
        let mut member = false;
        if let (Some(session), Some(tokens)) = (session, tokens) {
            match check(&session, &tokens).await? {
                Checked::Valid(claims) => {
                    if let Some(user) = request.user::<S::User>().await? {
                        RequestUser::insert(request.extensions_mut(), Member::new(user, claims));
                        member = true;
                    }
                }
                Checked::Invalid { reason, workos_id } => {
                    return invalidate::<S::User>(request, reason, workos_id).await;
                }
                Checked::Unavailable => return Err(workos_unavailable()),
            }
        }

        let response = next.run(request).await;
        if !member && is_guest_authorizing_member::<S::User>(&response) {
            return Err(guest_denied());
        }
        Ok(response)
    }
}

/// What [`check`] found.
enum Checked {
    /// The tokens (as stored, or just refreshed) are valid.
    Valid(Claims),
    /// The session is over.
    Invalid {
        reason: Reason,
        /// The WorkOS user, when a token verified (an expired one whose refresh failed).
        workos_id: Option<String>,
    },
    /// WorkOS was down during the refresh and `WORKOS_REFRESH_OUTAGE=keep`: keep the session.
    Unavailable,
}

/// Steps 3–5: verify, refresh once when that can help, and write refreshed tokens back.
async fn check(session: &Session, tokens: &TokenSet) -> laravel::Result<Checked> {
    let verifier = laravel::resolve::<Verifier>().await?;
    let expired = match verifier.verify(tokens).await {
        Ok(verified) if !verified.needs_refresh => return Ok(Checked::Valid(verified.claims)),
        Ok(verified) => Some(verified.claims),
        Err(Error::Session(reason)) if Verifier::is_final_rejection(tokens) => {
            return Ok(Checked::Invalid {
                reason,
                workos_id: None,
            });
        }
        Err(Error::Session(_)) => None,
        Err(error) => return Err(error.into_laravel()),
    };
    let workos_id = expired.map(|claims| claims.sub);
    let invalid = |reason| {
        Ok(Checked::Invalid {
            reason,
            workos_id: workos_id.clone(),
        })
    };

    let refresher = laravel::resolve::<Refresher>().await?;
    let refreshed = match refresher.refresh_or_fail(tokens).await {
        Ok(refreshed) => refreshed,
        Err(failure) if failure.outage && keeps_session_in_outage() => {
            return Ok(Checked::Unavailable);
        }
        Err(failure) => return invalid(failure.reason),
    };
    // Verify what WorkOS just sent too; a second failure ends the session (no second refresh).
    let claims = match verifier.verify(&refreshed.tokens).await {
        Ok(verified) if !verified.needs_refresh => verified.claims,
        Ok(_) => return invalid(Reason::RefreshFailed),
        Err(Error::Session(reason)) => return invalid(reason),
        Err(error) => return Err(error.into_laravel()),
    };

    session.put(SESSION_KEY, &refreshed.tokens);
    if !refreshed.reused {
        laravel::event::dispatch(SessionRefreshed {
            workos_id: claims.sub.clone(),
            session_id: claims.sid.clone(),
            organization_id: claims.org_id.clone(),
        })
        .await?;
    }
    Ok(Checked::Valid(claims))
}

/// Whether `WORKOS_REFRESH_OUTAGE=keep`.
fn keeps_session_in_outage() -> bool {
    laravel::config()
        .get::<crate::config::WorkosConfig>()
        .is_some_and(|config| config.refresh_outage == crate::config::RefreshOutage::Keep)
}

/// The `503` for a request whose refresh failed while WorkOS was down, under
/// `WORKOS_REFRESH_OUTAGE=keep`. The session and its tokens stay.
fn workos_unavailable() -> laravel::Error {
    laravel::Error::new(
        StatusCode::SERVICE_UNAVAILABLE,
        Error::Session(Reason::RefreshFailed),
    )
}

/// Step 5: log out, then redirect to `/` (PHP), or `401` for a request that expects JSON.
async fn invalidate<U: Authenticatable>(
    request: Request,
    reason: Reason,
    workos_id: Option<String>,
) -> laravel::Result<Response> {
    let json = request.expects_json();
    // Invalidates the session (new ID and CSRF token, data flushed), which drops the tokens.
    drop(logout_user::<U>(request).await?);
    laravel::event::dispatch(SessionInvalidated { workos_id, reason }).await?;
    if json {
        return Err(laravel_http::auth::unauthenticated());
    }
    Ok(Redirect::to("/").into_response())
}

/// Whether `request` is for our login or callback route, which run before there is a session to
/// check (PHP doesn't validate them either): a broken session must not stop a new login.
fn is_login_flow(request: &Request) -> bool {
    let config = laravel::config()
        .get::<crate::config::WorkosConfig>()
        .cloned()
        .unwrap_or_default();
    if !config.routes.enabled {
        return false;
    }
    let prefix = config.routes.prefix.trim_end_matches('/');
    let path = request.uri().path();
    path.strip_prefix(prefix)
        .is_some_and(|rest| rest == "/login" || rest == "/callback")
}

/// Whether the response is the framework's `500` for authorizing against `Member<U>` without a
/// member: `Auth::<Member<U>>::of` finds no guard for `Member<U>` and no preset.
///
/// Matched on the framework's message, which is safe only because `laravel-rust-http` is pinned
/// exactly; `tests/session_middleware.rs` catches drift.
fn is_guest_authorizing_member<U: Authenticatable>(response: &Response) -> bool {
    if response.status() != StatusCode::INTERNAL_SERVER_ERROR {
        return false;
    }
    let Some(handled) = response.extensions().get::<laravel_http::errors::Handled>() else {
        return false;
    };
    let message = handled.error.to_string();
    message.contains("no session guard logs in")
        && message.contains(&format!("`{}`", type_name::<Member<U>>()))
}

/// The `403` "This action is unauthorized." that a guest gets from any denied ability.
fn guest_denied() -> laravel::Error {
    crate::member::not_a_member()
}

/// Logs the session guard's user out from middleware.
///
/// Middleware can't reach `Auth::of(parts)` directly (`Request::parts()` is crate-private), so this
/// round-trips through `http::Request` (U0 spike, point 3). Already-read input survives; only
/// per-request caches reset. FW-2 would remove it.
pub(crate) async fn logout_user<U: Authenticatable>(request: Request) -> laravel::Result<Request> {
    let (parts, body) = request.into_http().into_parts();
    Auth::<U>::of(&parts).await?.logout().await?;
    Ok(Request::from_http(http::Request::from_parts(parts, body)))
}

/// Step 1: when a `Member<U>` is preset (a test's `acting_as(&member)`), copy its user to the
/// session guard's `RequestUser<U>` so `Authenticate` sees it. Returns whether a member was preset,
/// in which case the middleware skips verification (U0 spike, point 5).
pub(crate) async fn mirror_preset_member<U: Authenticatable>(
    request: &mut Request,
) -> laravel::Result<bool> {
    if request.extension::<RequestUser<Member<U>>>().is_none() {
        return Ok(false);
    }
    if request.extension::<RequestUser<U>>().is_none()
        && let Some(member) = request.user::<Member<U>>().await?
    {
        RequestUser::insert(request.extensions_mut(), member.user().clone());
        // Re-insert the member so the erased request user stays the member (same ID either way).
        RequestUser::insert(request.extensions_mut(), member);
    }
    Ok(true)
}

type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// The local user the callback signed in.
#[derive(Debug)]
pub(crate) struct SignedInUser {
    /// The local user's ID, serialized.
    pub(crate) user_id: serde_json::Value,
}

/// The store-specific half of the callback and logout, type-erased so the route handlers aren't
/// generic over the store. The provider registers one for its `S` as a container instance.
#[derive(Clone, Copy)]
pub(crate) struct SessionLogin {
    sign_in: for<'a> fn(&'a Parts, &'a Profile) -> BoxFuture<'a, laravel::Result<SignedInUser>>,
    sign_out: for<'a> fn(&'a Parts) -> BoxFuture<'a, laravel::Result<()>>,
}

impl SessionLogin {
    /// The hook for store `S`.
    pub(crate) fn new<S: UserStore>() -> Self {
        Self {
            sign_in: sign_in_boxed::<S>,
            sign_out: sign_out_boxed::<S>,
        }
    }

    /// Syncs `profile` into the store, dispatches [`UserRegistered`] for a new user (PHP fires
    /// `Registered` here), and logs the user in to the session guard (which regenerates the
    /// session ID).
    pub(crate) async fn sign_in(
        &self,
        parts: &Parts,
        profile: &Profile,
    ) -> laravel::Result<SignedInUser> {
        (self.sign_in)(parts, profile).await
    }

    /// Logs the session guard's user out (which invalidates the session).
    pub(crate) async fn sign_out(&self, parts: &Parts) -> laravel::Result<()> {
        (self.sign_out)(parts).await
    }
}

impl std::fmt::Debug for SessionLogin {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SessionLogin").finish_non_exhaustive()
    }
}

fn sign_in_boxed<'a, S: UserStore>(
    parts: &'a Parts,
    profile: &'a Profile,
) -> BoxFuture<'a, laravel::Result<SignedInUser>> {
    Box::pin(sign_in::<S>(parts, profile))
}

fn sign_out_boxed<S: UserStore>(parts: &Parts) -> BoxFuture<'_, laravel::Result<()>> {
    Box::pin(async move { Auth::<S::User>::of(parts).await?.logout().await })
}

async fn sign_in<S: UserStore>(parts: &Parts, profile: &Profile) -> laravel::Result<SignedInUser> {
    let store = laravel::resolve::<S>().await?;
    let synced = store.sync(profile).await?;
    let created = synced.was_created();
    let user = synced.into_user();
    let user_id = serde_json::to_value(user.auth_id())?;
    if created {
        laravel::event::dispatch(UserRegistered {
            workos_id: profile.workos_id.clone(),
            user_id: user_id.clone(),
            email: profile.email.clone(),
        })
        .await?;
    }
    // `Request::parts()` is crate-private, so the handler round-trips through `http::Request`
    // to reach `Auth::of` (U0 spike, point 3; FW-2 would remove it).
    Auth::<S::User>::of(parts).await?.login(&user).await?;
    Ok(SignedInUser { user_id })
}
