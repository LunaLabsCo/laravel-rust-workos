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

use std::marker::PhantomData;

use laravel::auth::{Auth, Authenticatable};
use laravel::http::{Middleware, Next, Request, Response};
use laravel_http::auth::RequestUser;

use crate::member::Member;

use crate::store::UserStore;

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
