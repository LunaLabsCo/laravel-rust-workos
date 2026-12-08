//! The WorkOS SDK, wired to Laravel's HTTP client.
//!
//! [`LaravelTransport`] sends every SDK request through `laravel::http::client`, so there is one
//! reqwest in the build (laravel-rust's 0.13) and `client::fake()` intercepts WorkOS calls in tests.
//! [`Workos`] is the container singleton: one `workos::Client` per process. The client caches the
//! JWKS itself (its `session_jwks`), shared by every `SessionManager` built on it.

use std::sync::Arc;

use async_trait::async_trait;
use laravel::context::Context;
use laravel::http::client;
use workos::transport::{
    HttpRequest, HttpResponse, HttpTransport, SharedTransport, TransportError,
};

use crate::config::WorkosConfig;
use crate::error::{OutsideApplication, Result};

/// A WorkOS [`HttpTransport`] over `laravel::http::client`.
///
/// Laravel's client needs an application context. Outside one (a plain `tokio::spawn`, a test
/// without `#[laravel::test]`), [`execute`](HttpTransport::execute) returns a
/// [`TransportError`] wrapping [`OutsideApplication`] instead of panicking; the SDK doesn't retry it,
/// and [`crate::Error`] maps it to [`crate::Error::OutsideApplication`].
#[derive(Clone, Copy, Debug, Default)]
pub struct LaravelTransport;

#[async_trait]
impl HttpTransport for LaravelTransport {
    async fn execute(&self, req: HttpRequest) -> std::result::Result<HttpResponse, TransportError> {
        if Context::current().is_none() {
            return Err(TransportError::other(OutsideApplication));
        }

        let mut pending = client::request(req.method, req.url);
        for (name, value) in &req.headers {
            if let Ok(value) = value.to_str() {
                pending = pending.header(name.as_str(), value);
            }
        }
        if let Some(body) = req.body {
            let content_type = req
                .headers
                .get(http::header::CONTENT_TYPE)
                .and_then(|v| v.to_str().ok())
                .unwrap_or("application/json")
                .to_owned();
            pending = pending.body(body, content_type);
        }
        match pending.send().await {
            Ok(response) => Ok(HttpResponse {
                status: response.status(),
                headers: response.headers().clone(),
                body: response.bytes().clone(),
            }),
            Err(client::Error::Connection(error)) => Err(TransportError::connect(error)),
            Err(error) => Err(TransportError::other(error)),
        }
    }
}

/// Builds a `workos::Client` that sends through [`LaravelTransport`].
pub fn workos_client(api_key: &str, client_id: &str, base_url: &str) -> workos::Client {
    workos_client_with(api_key, client_id, base_url, Arc::new(LaravelTransport))
}

/// Builds a `workos::Client` over any transport, such as `testing::FakeWorkos`.
pub fn workos_client_with(
    api_key: &str,
    client_id: &str,
    base_url: &str,
    transport: SharedTransport,
) -> workos::Client {
    workos::Client::builder()
        .api_key(api_key)
        .client_id(client_id)
        .base_url(base_url)
        .transport(transport)
        .build()
}

/// The WorkOS service: one `workos::Client` (cheap to clone; clones share the JWKS cache).
///
/// The provider registers it as a container singleton; resolve it with
/// `laravel::resolve::<Workos>().await?` or inject it with `Inject<Workos>`.
#[derive(Clone)]
pub struct Workos {
    client: workos::Client,
}

impl Workos {
    /// Builds the service from config over [`LaravelTransport`]. Fails when the client ID or API
    /// key is unset.
    pub fn from_config(config: &WorkosConfig) -> Result<Self> {
        Self::with_transport(config, Arc::new(LaravelTransport))
    }

    /// Builds the service over any transport.
    pub fn with_transport(config: &WorkosConfig, transport: SharedTransport) -> Result<Self> {
        let credentials = config.credentials()?;
        let client = workos_client_with(
            credentials.api_key,
            credentials.client_id,
            &config.base_url,
            transport,
        );
        Ok(Self::from_client(client))
    }

    /// Wraps an existing client.
    pub fn from_client(client: workos::Client) -> Self {
        Self { client }
    }

    /// The SDK client.
    pub fn client(&self) -> &workos::Client {
        &self.client
    }

    /// The client ID.
    pub fn client_id(&self) -> &str {
        self.client.client_id()
    }
}

impl std::fmt::Debug for Workos {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Workos")
            .field("base_url", &self.client.base_url())
            .finish_non_exhaustive()
    }
}
