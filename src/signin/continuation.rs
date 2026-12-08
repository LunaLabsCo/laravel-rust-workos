//! WorkOS's continuation errors: an authenticate call that needs another step first.
//!
//! WorkOS answers them like any other error, but their bodies carry what the next step needs,
//! above all the `pending_authentication_token`. The SDK keeps the body only in
//! [`ApiError::raw_body`](workos::ApiError): none of its models has the token, and
//! `From<workos::Error> for crate::Error` drops the body. So the body is parsed here, from the SDK
//! error, before anything converts it. The parser keys on `code` (or `error`), never on the HTTP
//! status.

use serde::{Deserialize, Serialize};
use workos::SecretString;

/// A step between the first sign-in call and a signed-in user.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
#[non_exhaustive]
pub enum Step {
    /// `verify-email`: enter the code WorkOS emailed (`email_verification_required`).
    VerifyEmail,
    /// `magic-code`: enter the code sent by `POST {prefix}/magic-code`. The crate's own step.
    MagicCode,
    /// `two-factor`: enter a TOTP code (`mfa_challenge`).
    TwoFactor,
    /// `two-factor-enrol`: scan the QR code, then enter a TOTP code (`mfa_enrollment`).
    TwoFactorEnrol,
    /// `organization`: pick one of the user's organizations (`organization_selection_required`).
    Organization,
    /// `radar`: enter the code Radar emailed (`radar_email_challenge`).
    Radar,
}

impl Step {
    /// The step's name in props and JSON, such as `two-factor-enrol`.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::VerifyEmail => "verify-email",
            Self::MagicCode => "magic-code",
            Self::TwoFactor => "two-factor",
            Self::TwoFactorEnrol => "two-factor-enrol",
            Self::Organization => "organization",
            Self::Radar => "radar",
        }
    }

    /// The step for a continuation `code`. `radar_sms_challenge` isn't supported (its own error).
    fn of_code(code: &str) -> Option<Self> {
        Some(match code {
            "email_verification_required" => Self::VerifyEmail,
            "mfa_challenge" => Self::TwoFactor,
            "mfa_enrollment" => Self::TwoFactorEnrol,
            "organization_selection_required" => Self::Organization,
            "radar_email_challenge" => Self::Radar,
            _ => return None,
        })
    }
}

impl std::fmt::Display for Step {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// A TOTP factor offered by `mfa_challenge`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct Factor {
    /// The factor ID, such as `auth_factor_01…`.
    pub id: String,
    /// The factor type, such as `totp`.
    #[serde(rename = "type", default = "totp")]
    pub kind: String,
}

fn totp() -> String {
    "totp".to_owned()
}

/// An organization offered by `organization_selection_required`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct Organization {
    /// The organization ID, such as `org_01…`.
    pub id: String,
    /// Its name.
    #[serde(default)]
    pub name: String,
}

/// A continuation error's body: the step, the pending token, and what the step shows.
#[derive(Clone, Debug)]
pub(crate) struct Continuation {
    pub(crate) step: Step,
    /// `pending_authentication_token`.
    pub(crate) token: SecretString,
    /// The email WorkOS names, if any (`email`, else `user.email`).
    pub(crate) email: Option<String>,
    /// The WorkOS user ID (`user.id`), if the body has the user.
    pub(crate) user_id: Option<String>,
    pub(crate) email_verification_id: Option<String>,
    pub(crate) factors: Vec<Factor>,
    pub(crate) organizations: Vec<Organization>,
    pub(crate) radar_challenge_id: Option<String>,
}

#[derive(Deserialize)]
struct Body {
    code: Option<String>,
    error: Option<String>,
    pending_authentication_token: Option<String>,
    email: Option<String>,
    email_verification_id: Option<String>,
    #[serde(default)]
    authentication_factors: Vec<Factor>,
    #[serde(default)]
    organizations: Vec<Organization>,
    radar_challenge_id: Option<String>,
    user: Option<User>,
}

#[derive(Deserialize)]
struct User {
    id: Option<String>,
    email: Option<String>,
}

impl Continuation {
    /// The continuation in a WorkOS error, or `None` when it isn't one (or has no pending token).
    pub(crate) fn from_workos(error: &workos::Error) -> Option<Self> {
        match error {
            workos::Error::Api(api) => Self::from_body(&api.raw_body),
            _ => None,
        }
    }

    /// Parses a WorkOS error body.
    pub(crate) fn from_body(body: &[u8]) -> Option<Self> {
        let body: Body = serde_json::from_slice(body).ok()?;
        let step = Step::of_code(body.code.as_deref().or(body.error.as_deref())?)?;
        let token = body
            .pending_authentication_token
            .filter(|t| !t.is_empty())?;
        let (user_id, user_email) = body.user.map_or((None, None), |user| (user.id, user.email));
        Some(Self {
            step,
            token: token.into(),
            email: body.email.or(user_email),
            user_id,
            email_verification_id: body.email_verification_id,
            factors: body.authentication_factors,
            organizations: body.organizations,
            radar_challenge_id: body.radar_challenge_id,
        })
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn parse(body: serde_json::Value) -> Option<Continuation> {
        Continuation::from_body(&serde_json::to_vec(&body).unwrap())
    }

    /// The C0 spike's body (403): no `user`, so no user ID; `email_verification_id` leads to it.
    #[test]
    fn email_verification_carries_the_email_and_verification_id() {
        let c = parse(json!({
            "code": "email_verification_required",
            "message": "Email ownership must be verified before authentication.",
            "email": "ada@example.com",
            "pending_authentication_token": "tok_1",
            "email_verification_id": "email_verification_01",
        }))
        .unwrap();
        assert_eq!(c.step, Step::VerifyEmail);
        assert_eq!(c.token.expose(), "tok_1");
        assert_eq!(c.email.as_deref(), Some("ada@example.com"));
        assert_eq!(
            c.email_verification_id.as_deref(),
            Some("email_verification_01")
        );
        assert_eq!(c.user_id, None);
    }

    #[test]
    fn mfa_challenge_carries_the_factors_and_the_user() {
        let c = parse(json!({
            "code": "mfa_challenge",
            "message": "The user must complete an MFA challenge to finish authenticating.",
            "pending_authentication_token": "tok_2",
            "authentication_factors": [{ "object": "authentication_factor", "id": "auth_factor_01", "type": "totp" }],
            "user": { "object": "user", "id": "user_01", "email": "ada@example.com" },
        }))
        .unwrap();
        assert_eq!(c.step, Step::TwoFactor);
        assert_eq!(c.factors.len(), 1);
        assert_eq!(c.factors[0].id, "auth_factor_01");
        assert_eq!(c.factors[0].kind, "totp");
        assert_eq!(c.user_id.as_deref(), Some("user_01"));
        assert_eq!(c.email.as_deref(), Some("ada@example.com"));
    }

    #[test]
    fn every_continuation_code_has_a_step() {
        for (code, step) in [
            ("email_verification_required", Step::VerifyEmail),
            ("mfa_enrollment", Step::TwoFactorEnrol),
            ("mfa_challenge", Step::TwoFactor),
            ("organization_selection_required", Step::Organization),
            ("radar_email_challenge", Step::Radar),
        ] {
            let c = parse(json!({ "code": code, "pending_authentication_token": "t" })).unwrap();
            assert_eq!(c.step, step, "{code}");
        }
        // OAuth-style bodies name the code in `error`.
        let c = parse(json!({ "error": "mfa_enrollment", "pending_authentication_token": "t" }));
        assert_eq!(c.unwrap().step, Step::TwoFactorEnrol);
    }

    /// The C0 spike's body (403), with a full `user`.
    #[test]
    fn organizations_and_radar_ids_are_kept() {
        let c = parse(json!({
            "code": "organization_selection_required",
            "message": "The user must choose an organization to finish their authentication.",
            "pending_authentication_token": "t",
            "user": { "object": "user", "id": "user_01", "email": "ada@example.net", "email_verified": true },
            "organizations": [{ "id": "org_a", "name": "Acme" }, { "id": "org_b", "name": "Beta" }],
        }))
        .unwrap();
        assert_eq!(c.user_id.as_deref(), Some("user_01"));
        assert_eq!(c.email.as_deref(), Some("ada@example.net"));
        assert_eq!(
            c.organizations,
            [
                Organization {
                    id: "org_a".into(),
                    name: "Acme".into()
                },
                Organization {
                    id: "org_b".into(),
                    name: "Beta".into()
                },
            ]
        );
        let c = parse(json!({
            "code": "radar_email_challenge",
            "pending_authentication_token": "t",
            "radar_challenge_id": "radar_1",
        }))
        .unwrap();
        assert_eq!(c.radar_challenge_id.as_deref(), Some("radar_1"));
    }

    #[test]
    fn other_errors_and_tokenless_bodies_are_not_continuations() {
        for body in [
            json!({ "code": "invalid_credentials", "message": "Invalid credentials." }),
            json!({ "code": "sso_required", "connection_ids": ["conn_1"] }),
            json!({ "code": "radar_sms_challenge", "pending_authentication_token": "t" }),
            json!({ "code": "mfa_challenge" }),
            json!({ "code": "mfa_challenge", "pending_authentication_token": "" }),
            json!("not an object"),
        ] {
            assert!(parse(body.clone()).is_none(), "{body}");
        }
        assert!(Continuation::from_body(b"<html>502</html>").is_none());
    }

    #[test]
    fn steps_serialize_kebab_case() {
        for step in [
            Step::VerifyEmail,
            Step::MagicCode,
            Step::TwoFactor,
            Step::TwoFactorEnrol,
            Step::Organization,
            Step::Radar,
        ] {
            assert_eq!(serde_json::to_value(step).unwrap(), step.as_str());
        }
    }
}
