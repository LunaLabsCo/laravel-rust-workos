use laravel::auth::Authenticatable;
use laravel::testing::TestRequest;

use crate::claims::{Claims, Impersonator};
use crate::member::Member;
use crate::session::TokenSet;

/// Builds a [`Member<U>`] for tests.
///
/// ```ignore
/// let member = MemberBuilder::new(user).org("org_1").role("admin").permissions(["posts:write"]).build();
/// ```
#[derive(Clone, Debug)]
#[must_use]
pub struct MemberBuilder<U> {
    user: U,
    claims: Claims,
}

impl<U: Authenticatable> MemberBuilder<U> {
    /// A member with `user`, WorkOS ID `user_test`, session `session_test`, no organization.
    pub fn new(user: U) -> Self {
        Self {
            user,
            claims: Claims::new("user_test", "session_test", super::mint::now() + 300),
        }
    }

    /// Sets the WorkOS user ID.
    pub fn workos_id(mut self, workos_id: impl Into<String>) -> Self {
        self.claims.sub = workos_id.into();
        self
    }

    /// Sets the organization.
    pub fn org(mut self, org_id: impl Into<String>) -> Self {
        self.claims.org_id = Some(org_id.into());
        self
    }

    /// Sets the role, and lists it in `roles` too, like [`TokenBuilder::role`](super::TokenBuilder::role).
    pub fn role(mut self, role: impl Into<String>) -> Self {
        super::mint::set_role(&mut self.claims, role.into());
        self
    }

    /// Sets the roles, and the role to the first one if no role is set, like
    /// [`TokenBuilder::roles`](super::TokenBuilder::roles).
    pub fn roles<I: IntoIterator<Item = S>, S: Into<String>>(mut self, roles: I) -> Self {
        super::mint::set_roles(
            &mut self.claims,
            roles.into_iter().map(Into::into).collect(),
        );
        self
    }

    /// Sets the permissions.
    pub fn permissions<I: IntoIterator<Item = S>, S: Into<String>>(
        mut self,
        permissions: I,
    ) -> Self {
        self.claims.permissions = permissions.into_iter().map(Into::into).collect();
        self
    }

    /// Marks the member as impersonated.
    pub fn impersonator(mut self, email: impl Into<String>, reason: Option<&str>) -> Self {
        self.claims.impersonator = Some(Impersonator {
            email: email.into(),
            reason: reason.map(str::to_owned),
        });
        self
    }

    /// The member.
    pub fn build(self) -> Member<U> {
        Member::new(self.user, self.claims)
    }
}

/// `acting_as` for a [`Member<U>`] that also presets the plain user, so a route behind
/// `Authenticate` (which asks the session guard for `U`) sees the member's user (U0 point 5).
///
/// Plain `.acting_as(&member)` also works on `web` routes, because the session middleware copies
/// the member's user to the session guard; this helper works on any route.
pub trait ActingAsMember: Sized {
    /// Acts as `member` (and as `member.user()`) for this request.
    fn acting_as_member<U: Authenticatable>(self, member: &Member<U>) -> Self;
}

impl ActingAsMember for TestRequest {
    fn acting_as_member<U: Authenticatable>(self, member: &Member<U>) -> Self {
        // The second preset wins the framework's erased-user slot; the ID is the same either way.
        self.acting_as(member.user()).acting_as(member)
    }
}

/// The session values that hold `tokens`, for `.with_session(session_with_tokens(&tokens))`, so a
/// test exercises the full session middleware.
pub fn session_with_tokens(tokens: &TokenSet) -> serde_json::Value {
    let mut session = serde_json::Map::new();
    session.insert(
        crate::session::SESSION_KEY.to_owned(),
        serde_json::to_value(tokens).expect("a token set serializes"),
    );
    serde_json::Value::Object(session)
}

/// A sealed `wos-session` cookie value for `member` (v0.3). **Not implemented in 0.1:** panics.
#[cfg(feature = "session-sealed")]
#[cfg_attr(docsrs, doc(cfg(feature = "session-sealed")))]
#[allow(unused_variables, reason = "S5 (v0.3) stub")]
pub fn sealed_cookie_for<U>(member: &Member<U>, password: &str) -> crate::Result<String> {
    todo!("S5")
}
