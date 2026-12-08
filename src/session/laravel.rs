//! session-laravel: the WorkOS tokens live in the Laravel session.
//!
//! [`WorkosSession<S>`] is appended to the `web` group after `StartSession`; web-group middleware
//! runs before a route's `Authenticate` (U0 spike, point 3). On every request:
//!
//! 1. A member already preset (a test's `acting_as(&member)`) → copy its user to the session
//!    guard's `RequestUser<S::User>` if that isn't set, so `Authenticate` sees it, then pass
//!    through without verifying (U0 point 5; PHP's `actingAs` works on `auth` routes too).
//! 2. No tokens in the session → pass through (guest, or a user who didn't sign in with WorkOS).
//! 3. Verify the access token ([`crate::verify`]).
//! 4. Expired → refresh, single-flight per `sid` ([`crate::refresh`]); write the new tokens back
//!    and dispatch [`SessionRefreshed`](crate::events::SessionRefreshed).
//! 5. **Any** verification or refresh failure (Q15, PHP behaviour) → log out with
//!    `logout_user`, forget the tokens, and dispatch
//!    [`SessionInvalidated`](crate::events::SessionInvalidated). Then either continue as a guest
//!    (what the U0 spike tested) or redirect to `/` (what PHP's `ValidateSessionWithWorkOS` does):
//!    **open, decided in U7.**
//! 6. Valid → load the session user with `request.user::<S::User>()` and
//!    `RequestUser::insert(.., Member::new(user, claims))`.
//!
//! The framework's erased request user survives a same-request logout: after step 5,
//! `request.authenticated()` is still `true` for the rest of that request (it only affects
//! `Throttle` keys and `current_password`).

use std::future::Future;
use std::marker::PhantomData;
use std::pin::Pin;

use laravel::auth::{Auth, Authenticatable};
use laravel::axum::http::request::Parts;
use laravel::http::{Middleware, Next, Request, Response};
use laravel_http::auth::RequestUser;

use crate::events::UserRegistered;
use crate::member::Member;
use crate::store::{Profile, UserStore};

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
    async fn handle(&self, request: Request, next: Next) -> laravel::Result<Response> {
        todo!(
            "U7: mirror preset → verify → refresh → write back → insert Member<S::User>; Q15 failures log out"
        )
    }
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
