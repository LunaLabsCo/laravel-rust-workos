use std::time::{Duration, SystemTime, UNIX_EPOCH};

use jsonwebtoken::{Algorithm, Header};
use serde_json::{Map, Value};

use crate::claims::Claims;

/// The issuer the minted tokens carry, like WorkOS's.
const ISSUER: &str = "https://api.workos.com";

/// The default lifetime of a minted token, like WorkOS's access tokens.
const DEFAULT_TTL: i64 = 300;

/// Seconds since the Unix epoch.
pub(crate) fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
}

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
    kid: String,
}

impl TokenBuilder {
    /// A token for WorkOS user `sub`, session `session_test`, expiring in 5 minutes.
    pub fn new(sub: impl Into<String>) -> Self {
        Self {
            claims: Claims::new(sub, "session_test", now() + DEFAULT_TTL),
            extra: Map::new(),
            kid: super::keys::KID.to_owned(),
        }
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

    /// Sets the role (the `role` claim), and lists it in `roles` too, so `Member::role()`,
    /// `roles()` and `has_role()` agree. WorkOS documents only the `role` claim; with multiple
    /// roles a token may also carry `roles`.
    pub fn role(mut self, role: impl Into<String>) -> Self {
        set_role(&mut self.claims, role.into());
        self
    }

    /// Sets the roles (the `roles` claim), and `role` to the first one if no role is set.
    pub fn roles<I: IntoIterator<Item = S>, S: Into<String>>(mut self, roles: I) -> Self {
        set_roles(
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

    /// Marks the token as impersonated.
    pub fn impersonator(mut self, email: impl Into<String>, reason: Option<&str>) -> Self {
        self.claims.impersonator = Some(crate::claims::Impersonator {
            email: email.into(),
            reason: reason.map(str::to_owned),
        });
        self
    }

    /// Expires in `ttl` from now.
    pub fn expires_in(mut self, ttl: Duration) -> Self {
        let ttl = i64::try_from(ttl.as_secs()).unwrap_or(i64::MAX);
        self.claims.exp = now().saturating_add(ttl);
        self
    }

    /// Already expired (the SDK has no clock hook, so this mints a past `exp`).
    pub fn expired(mut self) -> Self {
        self.claims.exp = now() - 60;
        self
    }

    /// Sets the header's `kid` (default [`keys::KID`](super::keys::KID)). Any other value names a
    /// key the JWKS doesn't have, so the SDK rejects the token.
    pub fn kid(mut self, kid: impl Into<String>) -> Self {
        self.kid = kid.into();
        self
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
    ///
    /// The payload is the claims plus `iat`, `auth_time` and `iss`, then every [`claim`](Self::claim)
    /// override. Unset optional claims are left out rather than written as `null` (the SDK reads
    /// `org_id` and `role` as plain strings, so a `null` would fail verification).
    pub fn build(self) -> String {
        let mut header = Header::new(Algorithm::RS256);
        header.kid = Some(self.kid.clone());
        jsonwebtoken::encode(&header, &self.payload(), super::keys::encoding_key())
            .expect("signing with the test key succeeds")
    }

    /// The JSON payload [`build`](Self::build) signs.
    pub(crate) fn payload(&self) -> Map<String, Value> {
        let Ok(Value::Object(mut payload)) = serde_json::to_value(&self.claims) else {
            unreachable!("claims serialize to a JSON object");
        };
        payload.retain(|_, value| !value.is_null());
        let issued = now();
        payload.insert("iat".to_owned(), issued.into());
        payload.insert("auth_time".to_owned(), issued.into());
        payload.insert("iss".to_owned(), ISSUER.into());
        payload.extend(self.extra.clone());
        payload
    }
}

/// Sets `role`, and adds it to `roles` when it isn't there, so `Member::role()`, `roles()` and
/// `has_role()` agree, as in a WorkOS token whose JWT template carries both claims.
///
/// WorkOS documents only the singular `role` claim (the selected organization membership's role);
/// `roles` (every role, with multiple roles enabled) is undocumented, so the builders keep the
/// two consistent rather than guess which one a token omits.
pub(crate) fn set_role(claims: &mut Claims, role: String) {
    if !claims.roles.contains(&role) {
        claims.roles.insert(0, role.clone());
    }
    claims.role = Some(role);
}

/// Sets `roles`, and `role` to the first of them when no role is set (see [`set_role`]).
pub(crate) fn set_roles(claims: &mut Claims, roles: Vec<String>) {
    if claims.role.is_none() {
        claims.role = roles.first().cloned();
    }
    if let Some(role) = &claims.role
        && !roles.contains(role)
    {
        claims.roles = std::iter::once(role.clone()).chain(roles).collect();
        return;
    }
    claims.roles = roles;
}

#[cfg(test)]
mod role_tests {
    use super::*;

    #[test]
    fn role_and_roles_stay_consistent() {
        let claims = TokenBuilder::new("user_01").role("admin");
        assert_eq!(claims.claims().role.as_deref(), Some("admin"));
        assert_eq!(claims.claims().roles, ["admin"]);

        let claims = TokenBuilder::new("user_01").roles(["billing", "support"]);
        assert_eq!(claims.claims().role.as_deref(), Some("billing"));
        assert_eq!(claims.claims().roles, ["billing", "support"]);

        let claims = TokenBuilder::new("user_01")
            .role("admin")
            .roles(["billing"]);
        assert_eq!(claims.claims().role.as_deref(), Some("admin"));
        assert_eq!(claims.claims().roles, ["admin", "billing"]);

        let claims = TokenBuilder::new("user_01")
            .roles(["billing", "admin"])
            .role("admin");
        assert_eq!(claims.claims().role.as_deref(), Some("admin"));
        assert_eq!(claims.claims().roles, ["billing", "admin"]);
    }
}
