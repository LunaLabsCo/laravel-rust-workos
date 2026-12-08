use crate::signin::{Factor, Organization, PendingState, Step, TotpEnrolment};

/// Builds a pending sign-in for a page test (`signin` feature):
/// `.with_session(PendingBuilder::new(Step::TwoFactor, "ada@example.com").session())`.
///
/// ```ignore
/// let session = PendingBuilder::new(Step::Organization, "ada@example.com")
///     .organization("org_a", "Acme")
///     .organization("org_b", "Beta")
///     .session();
/// app.get("/login").with_session(session).await.assert_see("Acme");
/// ```
#[derive(Clone, Debug)]
#[must_use]
pub struct PendingBuilder {
    state: PendingState,
}

impl PendingBuilder {
    /// A pending `step` for `email`, created now, with the pending token `pending_test`.
    pub fn new(step: Step, email: impl Into<String>) -> Self {
        let email: String = email.into();
        let mut state = PendingState::magic_code(&email, crate::signin::now());
        state.step = step;
        if step != Step::MagicCode {
            state.token = Some("pending_test".into());
        }
        Self { state }
    }

    /// Sets the pending token.
    pub fn token(mut self, token: impl Into<String>) -> Self {
        self.state.token = Some(token.into().into());
        self
    }

    /// Sets the WorkOS user ID.
    pub fn user(mut self, workos_id: impl Into<String>) -> Self {
        self.state.user_id = Some(workos_id.into());
        self
    }

    /// Sets the `email_verification_id` (step `verify-email`), such as the one
    /// [`FakeWorkos::pending_verification`](super::FakeWorkos::pending_verification) returns.
    pub fn email_verification(mut self, id: impl Into<String>) -> Self {
        self.state.email_verification_id = Some(id.into());
        self
    }

    /// Sets the `radar_challenge_id` (step `radar`).
    pub fn radar_challenge(mut self, id: impl Into<String>) -> Self {
        self.state.radar_challenge_id = Some(id.into());
        self
    }

    /// Adds a TOTP factor.
    pub fn factor(mut self, id: impl Into<String>) -> Self {
        self.state.factors.push(Factor {
            id: id.into(),
            kind: "totp".to_owned(),
        });
        self
    }

    /// Adds an organization to choose from.
    pub fn organization(mut self, id: impl Into<String>, name: impl Into<String>) -> Self {
        self.state.organizations.push(Organization {
            id: id.into(),
            name: name.into(),
        });
        self
    }

    /// Sets the TOTP enrolment (step `two-factor-enrol`). Without it, the step's first
    /// [`props`](crate::signin::props) enrols a factor at WorkOS for the [`user`](Self::user), as
    /// it does for a real visitor: a page test sets it, or sets a user the fake knows.
    pub fn totp(
        mut self,
        qr_code: impl Into<String>,
        secret: impl Into<String>,
        uri: impl Into<String>,
    ) -> Self {
        self.state.enrolment = Some(TotpEnrolment {
            qr_code: qr_code.into(),
            secret: secret.into(),
            uri: uri.into(),
        });
        self
    }

    /// Sets when it was created (unix seconds); it expires [`PENDING_TTL`](crate::signin::PENDING_TTL)
    /// later.
    pub fn created_at(mut self, unix_seconds: u64) -> Self {
        self.state.created_at = unix_seconds;
        self
    }

    /// Makes it expired: created just over [`PENDING_TTL`](crate::signin::PENDING_TTL) ago.
    pub fn expired(self) -> Self {
        let created = crate::signin::now().saturating_sub(crate::signin::PENDING_TTL.as_secs() + 1);
        self.created_at(created)
    }

    /// The session values that hold it, for `.with_session(..)`.
    pub fn session(&self) -> serde_json::Value {
        serde_json::json!({
            crate::signin::PENDING_KEY: serde_json::to_value(&self.state).expect("a pending state serializes"),
        })
    }
}
