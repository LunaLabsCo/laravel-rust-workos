//! The test kit (`testing` feature): mint tokens that pass the SDK's checks, fake WorkOS
//! in-process, and act as a member.
//!
//! ```ignore
//! use laravel_workos::testing::{FakeWorkos, MemberBuilder, TestWorkos};
//!
//! let fake = FakeWorkos::new("client_test").user(profile("user_01", "taylor@example.com"));
//! let app = TestWorkos::install(Application::configure().with_workos::<MemoryStore>(), &fake).create();
//! let member = MemberBuilder::new(user).org("org_1").role("admin").build();
//! app.get("/projects").acting_as(&member).await.assert_ok();
//! ```

use laravel::foundation::ApplicationBuilder;

use crate::config::WorkosConfig;
use crate::store::Profile;

mod acting;
mod fake;
pub mod keys;
mod mint;
#[cfg(feature = "signin")]
mod password;
#[cfg(feature = "signin")]
mod pending;
mod sign_in;

#[cfg(feature = "session-sealed")]
pub use self::acting::sealed_cookie_for;
pub use self::acting::{ActingAsMember, MemberBuilder, session_with_tokens};
#[cfg(feature = "signin")]
#[cfg_attr(docsrs, doc(cfg(feature = "signin")))]
pub use self::fake::PasswordResetLink;
pub use self::fake::{Continue, FakeWorkos, ImportedPasswordHash, Outcome, RecordedRequest};
pub use self::mint::TokenBuilder;
#[cfg(feature = "signin")]
#[cfg_attr(docsrs, doc(cfg(feature = "signin")))]
pub use self::password::{PasswordLogin, sign_in_with_password};
#[cfg(feature = "signin")]
#[cfg_attr(docsrs, doc(cfg(feature = "signin")))]
pub use self::pending::PendingBuilder;
pub use self::sign_in::{SignIn, sign_in};

/// Swaps the app's [`Workos`](crate::client::Workos) service for one over a [`FakeWorkos`].
#[derive(Debug)]
pub struct TestWorkos;

impl TestWorkos {
    /// Rebinds the `Workos` singleton to one over `fake` ([`FakeWorkos::workos`]: the app's
    /// `workos` config, the fake's client ID).
    ///
    /// It registers in an app `with_services` callback, which runs after every provider's
    /// `register` hook, so it replaces our provider's binding whether it is called before or after
    /// `with_workos`. Services built from `Workos` (the verifier, the refresher, `WorkosApiStore`)
    /// resolve it lazily and see the fake.
    ///
    /// It also binds `fake` itself, so a test body reaches it with
    /// [`FakeWorkos::current`] instead of keeping its own copy.
    pub fn install(builder: ApplicationBuilder, fake: &FakeWorkos) -> ApplicationBuilder {
        let fake = fake.clone();
        builder.with_services(move |app| {
            let config = app
                .config()
                .get::<WorkosConfig>()
                .cloned()
                .unwrap_or_default();
            let workos = fake
                .workos(&config)
                .expect("the fake fills in every credential");
            app.instance(workos);
            // For `FakeWorkos::current()` in test bodies.
            app.instance(fake.clone());
        })
    }
}

/// A [`Profile`] for tests: verified email, no names or avatar, a fixed `updated_at`.
///
/// `Profile` is `#[non_exhaustive]`; set more fields on the returned value, or chain
/// [`Profile::unverified`]:
///
/// ```ignore
/// let mallory = profile("user_mallory", "taylor@example.com").unverified();
/// ```
pub fn profile(workos_id: impl Into<String>, email: impl Into<String>) -> Profile {
    Profile {
        workos_id: workos_id.into(),
        email: email.into(),
        email_verified: true,
        first_name: None,
        last_name: None,
        avatar_url: None,
        updated_at: "2026-01-01T00:00:00.000Z".to_owned(),
    }
}

/// Builder methods for test profiles (`testing`).
impl Profile {
    /// The same profile with an email WorkOS hasn't verified (`email_verified = false`), such as
    /// someone who added another person's email to their own WorkOS account.
    #[must_use]
    pub fn unverified(mut self) -> Self {
        self.email_verified = false;
        self
    }
}

/// Signs webhook bodies the way WorkOS does (`t=<ms>,v1=<hex hmac>`).
///
/// **Not implemented in 0.1:** [`signature`](Self::signature) panics.
#[cfg(feature = "webhooks")]
#[cfg_attr(docsrs, doc(cfg(feature = "webhooks")))]
#[derive(Clone, Debug)]
#[allow(dead_code, reason = "W1 (v0.2) stub")]
pub struct WebhookBuilder {
    secret: String,
    timestamp: std::time::SystemTime,
}

#[cfg(feature = "webhooks")]
impl WebhookBuilder {
    /// A builder for `secret`, signing at the current time.
    pub fn new(secret: impl Into<String>) -> Self {
        Self {
            secret: secret.into(),
            timestamp: std::time::SystemTime::now(),
        }
    }

    /// Signs at `timestamp` instead (to test stale signatures).
    #[must_use]
    pub fn at(mut self, timestamp: std::time::SystemTime) -> Self {
        self.timestamp = timestamp;
        self
    }

    /// The `WorkOS-Signature` header value for `body`.
    #[allow(unused_variables, reason = "W1 (v0.2) stub")]
    pub fn signature(&self, body: &str) -> String {
        todo!("W1: workos::compute_webhook_signature")
    }
}
