use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use workos::transport::{
    HttpRequest, HttpResponse, HttpTransport, SharedTransport, TransportError,
};

use crate::client::Workos;
use crate::config::WorkosConfig;
use crate::store::Profile;

/// What the next refresh-token grant does.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub enum Outcome {
    /// New access and refresh tokens (rotation), the default.
    #[default]
    Ok,
    /// `401 invalid_grant` (revoked or already used).
    InvalidGrant,
    /// A `500` from WorkOS.
    ServerError,
}

/// One request the fake received.
#[derive(Clone, Debug)]
#[non_exhaustive]
pub struct RecordedRequest {
    /// The method.
    pub method: http::Method,
    /// The path, such as `/user_management/authenticate`.
    pub path: String,
    /// The body, if any.
    pub body: Option<serde_json::Value>,
}

/// An in-process WorkOS: an [`HttpTransport`] that serves JWKS, `authenticate` (code and refresh
/// grants), users, events and session revocation, and records every request. Needs no app
/// context, so unit tests run on plain tokio. Clones share state.
#[derive(Clone, Debug)]
pub struct FakeWorkos {
    inner: Arc<Mutex<State>>,
}

#[derive(Debug, Default)]
struct State {
    client_id: String,
    users: Vec<Profile>,
    refreshes: std::collections::VecDeque<Outcome>,
    requests: Vec<RecordedRequest>,
}

impl FakeWorkos {
    /// A fake for `client_id`, serving the test JWKS.
    pub fn new(client_id: impl Into<String>) -> Self {
        todo!("U2")
    }

    /// Adds a user that `GET /user_management/users/{id}` and the code exchange return.
    #[must_use]
    pub fn user(self, profile: Profile) -> Self {
        todo!("U2")
    }

    /// Queues the outcome of the next refresh-token grant.
    pub fn next_refresh(&self, outcome: Outcome) {
        todo!("U2")
    }

    /// Every request so far.
    pub fn requests(&self) -> Vec<RecordedRequest> {
        todo!("U2")
    }

    /// How many requests hit `path`.
    pub fn count(&self, method: http::Method, path: &str) -> usize {
        todo!("U2")
    }

    /// Panics unless a request hit `path`.
    pub fn assert_called(&self, method: http::Method, path: &str) {
        todo!("U2")
    }

    /// The fake as a shared transport.
    pub fn transport(&self) -> SharedTransport {
        Arc::new(self.clone())
    }

    /// A [`Workos`] service over the fake.
    pub fn workos(&self, config: &WorkosConfig) -> crate::Result<Workos> {
        Workos::with_transport(config, self.transport())
    }
}

#[async_trait]
impl HttpTransport for FakeWorkos {
    async fn execute(&self, req: HttpRequest) -> Result<HttpResponse, TransportError> {
        todo!("U2: route table")
    }
}
