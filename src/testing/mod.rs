//! The test kit (`testing` feature): mint tokens that pass the SDK's checks, fake WorkOS
//! in-process, and act as a member.
//!
//! ```ignore
//! use laravel_workos::testing::{FakeWorkos, MemberBuilder, TestWorkos};
//!
//! let fake = FakeWorkos::new("client_test");
//! let app = TestWorkos::install(Application::configure().with_workos::<MemoryStore>(), &fake).create();
//! let member = MemberBuilder::new(user).org("org_1").role("admin").build();
//! app.get("/projects").acting_as(&member).await.assert_ok();
//! ```

use laravel::foundation::ApplicationBuilder;

mod acting;
mod fake;
pub mod keys;
mod mint;

#[cfg(feature = "session-sealed")]
pub use self::acting::sealed_cookie_for;
pub use self::acting::{ActingAsMember, MemberBuilder, session_with_tokens};
pub use self::fake::{FakeWorkos, Outcome, RecordedRequest};
pub use self::mint::TokenBuilder;

/// Swaps the app's [`Workos`](crate::client::Workos) service for one over a [`FakeWorkos`].
#[derive(Debug)]
pub struct TestWorkos;

impl TestWorkos {
    /// Adds a provider, after ours, that rebinds the `Workos` singleton to `fake` (later
    /// registrations replace earlier ones).
    pub fn install(builder: ApplicationBuilder, fake: &FakeWorkos) -> ApplicationBuilder {
        todo!("U2")
    }
}

/// Signs webhook bodies the way WorkOS does (`t=<ms>,v1=<hex hmac>`).
#[cfg(feature = "webhooks")]
#[cfg_attr(docsrs, doc(cfg(feature = "webhooks")))]
#[derive(Clone, Debug)]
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
    pub fn signature(&self, body: &str) -> String {
        todo!("W1: workos::compute_webhook_signature")
    }
}
