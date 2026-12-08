use std::time::Duration;

use crate::claims::Claims;

/// Mints RS256 access tokens, signed with [`keys`](super::keys), that pass every SDK check: a
/// `kid`, `exp`, `sub`, a non-empty `sid`, `auth_time`, and no `sub_type`.
///
/// ```ignore
/// let token = TokenBuilder::new("user_01").org("org_1").role("admin").permissions(["posts:write"]).build();
/// ```
#[derive(Clone, Debug)]
#[must_use]
pub struct TokenBuilder {
    claims: Claims,
    extra: serde_json::Map<String, serde_json::Value>,
}

impl TokenBuilder {
    /// A token for WorkOS user `sub`, session `session_test`, expiring in 5 minutes.
    pub fn new(sub: impl Into<String>) -> Self {
        todo!("U2")
    }

    /// Sets the session ID.
    pub fn session(mut self, sid: impl Into<String>) -> Self {
        self.claims.sid = sid.into();
        self
    }

    /// Sets the organization.
    pub fn org(mut self, org_id: impl Into<String>) -> Self {
        self.claims.org_id = Some(org_id.into());
        self
    }

    /// Sets the role.
    pub fn role(mut self, role: impl Into<String>) -> Self {
        self.claims.role = Some(role.into());
        self
    }

    /// Sets the roles.
    pub fn roles<I: IntoIterator<Item = S>, S: Into<String>>(mut self, roles: I) -> Self {
        self.claims.roles = roles.into_iter().map(Into::into).collect();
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

    /// Marks the token as impersonated.
    pub fn impersonator(mut self, email: impl Into<String>, reason: Option<&str>) -> Self {
        self.claims.impersonator = Some(crate::claims::Impersonator {
            email: email.into(),
            reason: reason.map(str::to_owned),
        });
        self
    }

    /// Expires in `ttl` from now.
    pub fn expires_in(self, ttl: Duration) -> Self {
        todo!("U2")
    }

    /// Already expired (the SDK has no clock hook, so this mints a past `exp`).
    pub fn expired(self) -> Self {
        todo!("U2")
    }

    /// Adds or overrides any claim, such as `sub_type` to test rejection.
    pub fn claim(mut self, key: impl Into<String>, value: impl Into<serde_json::Value>) -> Self {
        self.extra.insert(key.into(), value.into());
        self
    }

    /// The claims so far.
    pub fn claims(&self) -> &Claims {
        &self.claims
    }

    /// Signs the token.
    pub fn build(self) -> String {
        todo!("U2: jsonwebtoken RS256 with kid = keys::KID")
    }
}
