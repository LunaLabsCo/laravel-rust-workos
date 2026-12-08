//! Ready-made abilities over [`Member<U>`], for `auth.can(..)` / `request.authorize(..)`.
//!
//! String checks only (Q7): permission and role slugs as they appear in the access token.
//!
//! ```ignore
//! use laravel_workos::abilities::has_permission;
//!
//! auth.authorize(has_permission::<User>, "projects:update").await?;
//! ```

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
