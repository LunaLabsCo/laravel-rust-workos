//! Ready-made abilities over [`Member<U>`], for `auth.can(..)` / `request.authorize(..)`.
//!
//! String checks only (Q7): permission and role slugs as they appear in the access token.
//!
//! ```ignore
//! use laravel_workos::abilities::has_permission;
//!
//! auth.authorize(has_permission::<User>, "projects:update").await?;
//! ```
//!
//! These are plain generic functions, not a `#[policy]`: the framework rejects generic policies.
//!
//! For a guest there is no member to check, and the framework fails
//! `request.authorize::<Member<U>, _, _>(..)` before any ability runs, because no guard serves
//! `Member<U>`. On `web` routes the session middleware turns that `500` into the `403` a guest gets
//! from any denied ability; elsewhere (the `api` group, routes outside any group) it stays a `500`,
//! so put routes that authorize against `Member<U>` behind `Authenticate` there.

use crate::member::Member;

/// Whether the member has `permission` in their active organization.
pub fn has_permission<U>(member: &Member<U>, permission: &str) -> bool {
    member.can_do(permission)
}

/// Whether the member has `role`.
pub fn has_role<U>(member: &Member<U>, role: &str) -> bool {
    member.has_role(role)
}

/// Whether the member's active organization is `organization`.
pub fn in_organization<U>(member: &Member<U>, organization: &str) -> bool {
    member.in_org(organization)
}
