//! [`Member<U>`]: the app's user plus the verified WorkOS claims, which is what policies see (Q3).
//!
//! ```ignore
//! #[policy]
//! impl ProjectPolicy {
//!     fn before(m: &Member<User>) -> Option<bool> { m.has_role("admin").then_some(true) }
//!     pub fn update(m: &Member<User>, p: &Project) -> bool {
//!         m.in_org(&p.org_id) && m.can_do("projects:update")
//!     }
//! }
//! ```
//!
//! How a member reaches handlers (proven by the U0 spike, `docs/research/spike-u0-results.md`):
//! the session middleware calls `laravel_http::auth::RequestUser::insert(.., member)` (gap L2).
//! That one preset feeds the [`Member<U>`] extractor, `Auth<Member<U>>`,
//! `request.user::<Member<U>>()` and `request.authorize::<Member<U>, _, _>(..)`.

use std::ops::Deref;
use std::sync::Arc;

use laravel::auth::{Access, Auth, Authenticatable};
use laravel::axum::extract::{FromRequestParts, OptionalFromRequestParts};
use laravel::axum::http::request::Parts;
use laravel::hash::PasswordHash;
use laravel::http::StatusCode;
use laravel::session::Session;
use laravel_http::auth::{Registry, RequestUser};

use crate::claims::{Claims, Impersonator};

/// The app's user `U` plus the verified WorkOS claims of the current session.
///
/// `Deref`s to `U`, so `member.email` works. It is `Authenticatable` with `U`'s ID, so policies
/// and `request.authorize::<Member<U>, _, _>(..)` can take it.
#[derive(Clone, Debug)]
pub struct Member<U> {
    user: U,
    claims: Arc<Claims>,
}

impl<U> Member<U> {
    /// Pairs a user with verified claims.
    pub fn new(user: U, claims: Claims) -> Self {
        Self {
            user,
            claims: Arc::new(claims),
        }
    }

    /// The app's user.
    pub fn user(&self) -> &U {
        &self.user
    }

    /// The app's user, by value.
    pub fn into_user(self) -> U {
        self.user
    }

    /// Every verified claim.
    pub fn claims(&self) -> &Claims {
        &self.claims
    }

    /// The active organization, if the user signed in with one (Q6: optional; each policy decides).
    pub fn organization(&self) -> Option<&str> {
        self.claims.org_id.as_deref()
    }

    /// Whether the active organization is `org`.
    pub fn in_org(&self, org: &str) -> bool {
        self.organization() == Some(org)
    }

    /// The role in the active organization.
    pub fn role(&self) -> Option<&str> {
        self.claims.role.as_deref()
    }

    /// Every role, when the JWT template includes `roles`.
    pub fn roles(&self) -> &[String] {
        &self.claims.roles
    }

    /// Whether `role` is the user's role or one of their roles.
    pub fn has_role(&self, role: &str) -> bool {
        self.role() == Some(role) || self.roles().iter().any(|r| r == role)
    }

    /// The permission slugs.
    pub fn permissions(&self) -> &[String] {
        &self.claims.permissions
    }

    /// Whether the user has `permission` in the active organization. Always `false` without an
    /// organization.
    pub fn can_do(&self, permission: &str) -> bool {
        self.organization().is_some() && self.permissions().iter().any(|p| p == permission)
    }

    /// The WorkOS session ID.
    pub fn session_id(&self) -> &str {
        &self.claims.sid
    }

    /// The WorkOS user ID.
    pub fn workos_id(&self) -> &str {
        &self.claims.sub
    }

    /// Set when a WorkOS staff member is impersonating the user.
    pub fn impersonator(&self) -> Option<&Impersonator> {
        self.claims.impersonator.as_ref()
    }
}

impl<U> Deref for Member<U> {
    type Target = U;

    fn deref(&self) -> &U {
        &self.user
    }
}

impl<U: Authenticatable> Authenticatable for Member<U> {
    type Id = U::Id;

    fn auth_id(&self) -> U::Id {
        self.user.auth_id()
    }

    fn auth_password(&self) -> Option<&PasswordHash> {
        None
    }

    fn remember_token(&self) -> Option<&str> {
        None
    }
}

/// The request's member, or `None` for a guest.
///
/// A guest is a request without a `RequestUser<Member<U>>` preset (set by the session middleware or
/// a test's `acting_as`). Other failures, such as a missing service, stay errors (U0 point 4).
pub async fn current_member<U: Authenticatable>(
    parts: &Parts,
) -> laravel::Result<Option<Member<U>>> {
    if parts.extensions.get::<RequestUser<Member<U>>>().is_none() {
        return Ok(None);
    }
    Auth::<Member<U>>::of(parts).await?.user().await
}

/// Requires a member.
///
/// - A guest gets the framework's `unauthenticated()` error: a redirect to the login page for
///   browsers, `401` for JSON (or without a login page). Like `Authenticate`, the redirect of a
///   `GET` remembers the page as `url.intended`, so the callback returns there: a route needs no
///   `Authenticate` in front of the extractor for that.
/// - A user who is logged in but has no WorkOS session (a password user, or a test's
///   `acting_as(&user)`) gets `403` "This action is unauthorized.", JSON or not: they are
///   authenticated, so sending them to the login page would be wrong.
///
/// Neither asks the framework for `Auth<Member<U>>`, which no guard serves, so neither logs an
/// error. The framework's own `Authenticated<Member<U>>` and `Auth<Member<U>>` extractors do (see
/// the README).
impl<U: Authenticatable, S: Send + Sync> FromRequestParts<S> for Member<U> {
    type Rejection = laravel::Error;

    async fn from_request_parts(parts: &mut Parts, _state: &S) -> Result<Self, Self::Rejection> {
        if let Some(member) = current_member(parts).await? {
            return Ok(member);
        }
        if is_authenticated::<U>(parts).await? {
            return Err(not_a_member());
        }
        Err(laravel_http::auth::unauthenticated())
    }
}

/// Whether a `U` is logged in without being a member: a `RequestUser<U>` preset (a request guard
/// or a test's `acting_as`), or the session guard's user.
///
/// Asks `Auth::<U>::of` only when the request has a session and a session guard logs in `U`,
/// since `Auth::of` fails (and the framework logs the failure) otherwise.
async fn is_authenticated<U: Authenticatable>(parts: &Parts) -> laravel::Result<bool> {
    if parts.extensions.get::<RequestUser<U>>().is_some() {
        return Ok(true);
    }
    if parts.extensions.get::<Session>().is_none() {
        return Ok(false);
    }
    let registry = laravel::resolve::<Registry>().await?;
    if registry.definition::<U>().is_err() {
        return Ok(false);
    }
    Ok(Auth::<U>::of(parts).await?.user().await?.is_some())
}

/// The `403` "This action is unauthorized." for a request without a member, the same as any
/// denied ability.
pub(crate) fn not_a_member() -> laravel::Error {
    match Access::from(false).authorize() {
        Err(error) => error,
        Ok(()) => laravel::Error::new(
            StatusCode::FORBIDDEN,
            crate::error::Error::Session(crate::error::Reason::NoSession),
        ),
    }
}

/// `Option<Member<U>>`: `None` for guests, on web and api routes alike.
impl<U: Authenticatable, S: Send + Sync> OptionalFromRequestParts<S> for Member<U> {
    type Rejection = laravel::Error;

    async fn from_request_parts(
        parts: &mut Parts,
        _state: &S,
    ) -> Result<Option<Self>, Self::Rejection> {
        current_member(parts).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn member(org: Option<&str>, role: Option<&str>, roles: &[&str], perms: &[&str]) -> Member<()> {
        let mut claims = Claims::new("user_01", "session_01", 0);
        claims.org_id = org.map(Into::into);
        claims.role = role.map(Into::into);
        claims.roles = roles.iter().map(|r| (*r).to_owned()).collect();
        claims.permissions = perms.iter().map(|p| (*p).to_owned()).collect();
        Member::new((), claims)
    }

    #[test]
    fn in_org_matches_only_the_active_organization() {
        let m = member(Some("org_01"), None, &[], &[]);
        assert!(m.in_org("org_01"));
        assert!(!m.in_org("org_02"));
        assert!(!member(None, None, &[], &[]).in_org("org_01"));
    }

    #[test]
    fn has_role_checks_role_and_roles() {
        let m = member(Some("org_01"), Some("admin"), &["billing", "support"], &[]);
        assert!(m.has_role("admin"));
        assert!(m.has_role("billing"));
        assert!(m.has_role("support"));
        assert!(!m.has_role("owner"));
        assert!(!member(None, None, &[], &[]).has_role("admin"));
    }

    #[test]
    fn can_do_needs_the_permission_and_an_organization() {
        let m = member(Some("org_01"), None, &[], &["projects:update"]);
        assert!(m.can_do("projects:update"));
        assert!(!m.can_do("projects:delete"));
        // Q6: without an organization, no permission holds.
        assert!(!member(None, None, &[], &["projects:update"]).can_do("projects:update"));
    }

    #[test]
    fn accessors_read_the_claims() {
        let m = member(Some("org_01"), Some("member"), &["member"], &["a"]);
        assert_eq!(m.organization(), Some("org_01"));
        assert_eq!(m.role(), Some("member"));
        assert_eq!(m.roles(), ["member"]);
        assert_eq!(m.permissions(), ["a"]);
        assert_eq!(m.workos_id(), "user_01");
        assert_eq!(m.session_id(), "session_01");
        assert!(m.impersonator().is_none());
    }
}
