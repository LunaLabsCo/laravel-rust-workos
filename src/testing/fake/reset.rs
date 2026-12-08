//! `FakeWorkos`'s password reset (`signin`): `POST /user_management/password_reset` and
//! `/password_reset/confirm`, and what the reset "email" held.

use http::StatusCode;
use serde_json::{Value, json};

use super::{FakeWorkos, State, TIMESTAMP, user_json};

/// A reset link the fake "emailed" ([`FakeWorkos::last_password_reset`]).
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct PasswordResetLink {
    /// The reset token, for `POST {prefix}/reset-password`.
    pub token: String,
    /// WorkOS's own `password_reset_url` (hosted AuthKit's page, as WorkOS's default is).
    pub url: String,
}

/// A reset token the fake issued.
#[derive(Clone, Debug)]
pub(super) struct Reset {
    token: String,
    email: String,
    user_id: String,
    used: bool,
}

/// The password a reset confirmation refuses, with WorkOS's `password_strength_error`.
pub(super) const WEAK_PASSWORD: &str = "weak";

impl FakeWorkos {
    /// The last reset link the fake created for `email` (case-insensitive), used or not.
    pub fn last_password_reset(&self, email: &str) -> Option<PasswordResetLink> {
        self.state()
            .resets
            .iter()
            .rev()
            .find(|reset| reset.email.eq_ignore_ascii_case(email))
            .map(|reset| PasswordResetLink {
                token: reset.token.clone(),
                url: authkit_url(&reset.token),
            })
    }
}

impl State {
    /// `POST /user_management/password_reset {email, locale}`: `201` with a token for a known
    /// email, `404 entity_not_found` for an unknown one (as WorkOS answers).
    pub(super) fn create_password_reset(&mut self, body: Option<&Value>) -> (StatusCode, Value) {
        let email = body
            .and_then(|b| b.get("email"))
            .and_then(Value::as_str)
            .unwrap_or_default();
        let Some(user) = self
            .users
            .iter()
            .find(|user| user.email.eq_ignore_ascii_case(email))
        else {
            return super::not_found("User");
        };
        self.issued += 1;
        let reset = Reset {
            token: format!("reset_fake_{}", self.issued),
            email: user.email.clone(),
            user_id: user.workos_id.clone(),
            used: false,
        };
        let body = json!({
            "object": "password_reset",
            "id": format!("password_reset_fake_{}", self.issued),
            "user_id": reset.user_id,
            "email": reset.email,
            "expires_at": "2026-01-01T00:15:00.000Z",
            "created_at": TIMESTAMP,
            "password_reset_token": reset.token,
            "password_reset_url": authkit_url(&reset.token),
        });
        self.resets.push(reset);
        (StatusCode::CREATED, body)
    }

    /// `POST /user_management/password_reset/confirm {token, new_password}`: a token works once
    /// (`404 password_reset_token_not_found` after, or for one the fake never issued);
    /// [`WEAK_PASSWORD`] fails WorkOS's policy (`400 password_reset_error`). Success sets the new
    /// password for the password grant, verifies the email and ends every session the user has:
    /// their refresh tokens answer `invalid_grant` from then on.
    pub(super) fn confirm_password_reset(&mut self, body: Option<&Value>) -> (StatusCode, Value) {
        let field = |key: &str| body.and_then(|b| b.get(key)).and_then(Value::as_str);
        let token = field("token").unwrap_or_default();
        let Some(index) = self
            .resets
            .iter()
            .position(|reset| reset.token == token && !reset.used)
        else {
            return (
                StatusCode::NOT_FOUND,
                json!({
                    "code": "password_reset_token_not_found",
                    "message": format!("Could not locate user with provided token: '{token}'"),
                }),
            );
        };
        if field("new_password") == Some(WEAK_PASSWORD) {
            // Not `create_user`'s `password_strength_error`: the live run's answer.
            return (
                StatusCode::BAD_REQUEST,
                json!({
                    "code": "password_reset_error",
                    "message": "Could not reset password.",
                    "errors": super::weak_password_rules(),
                }),
            );
        }
        self.resets[index].used = true;
        let user_id = self.resets[index].user_id.clone();
        // The new password replaces the old one (or an imported hash) for the password grant.
        if let Some(password) = field("new_password") {
            self.passwords.insert(
                user_id.clone(),
                super::users::Credential::Plain(password.to_owned()),
            );
        }
        let revoked: Vec<String> = self
            .sessions
            .iter()
            .filter(|(_, token)| token.claims().sub == user_id)
            .map(|(refresh_token, _)| refresh_token.clone())
            .collect();
        for refresh_token in revoked {
            self.sessions.remove(&refresh_token);
            self.revoked.insert(refresh_token);
        }
        let Some(user) = self.users.iter_mut().find(|user| user.workos_id == user_id) else {
            return super::not_found("User");
        };
        // WorkOS answers with the user as it was before the reset (`email_verified` still
        // `false` for an unverified one), and verifies the email right after (live run).
        let answer = json!({ "user": user_json(user) });
        user.email_verified = true;
        (StatusCode::OK, answer)
    }
}

/// Hosted AuthKit's reset page, WorkOS's default `password_reset_url`.
fn authkit_url(token: &str) -> String {
    format!("https://fake.authkit.app/reset-password?token={token}")
}
