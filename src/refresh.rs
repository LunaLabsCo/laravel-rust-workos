//! Refreshing sessions, single-flight per refresh token.
//!
//! WorkOS rotates refresh tokens: each one works once. Two concurrent requests refreshing the same
//! session would make the loser fail with `invalid_grant` and log the user out. The [`Refresher`]
//! lets one caller per refresh token call WorkOS and hands its outcome to every other caller that
//! presents the same token, for [`REUSE_WINDOW`] after the call started.
//!
//! The flights are keyed on a SHA-256 of the refresh token, not on the session ID in the access
//! token: the middleware also refreshes after an access token fails to verify, whose claims can't
//! be trusted, and only a caller holding the old refresh token is owed the new tokens.
//!
//! It is process-local; servers that share sessions without sticky routing can still race (F4 adds
//! a cache lock).
//!
//! **Failure policy (Q15, PHP behaviour):** any failed refresh (`invalid_grant`, a WorkOS error or
//! outage) ends the session: the caller logs the user out. There is no "503 and keep the session"
//! branch.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use sha2::{Digest, Sha256};
use tokio::sync::OnceCell;
use workos::resources::user_management::AuthenticateWithRefreshTokenParams;

use crate::client::Workos;
use crate::error::{Error, Reason, Result};
use crate::session::TokenSet;

/// How long a finished refresh's outcome is handed to later callers with the same refresh token.
pub const REUSE_WINDOW: Duration = Duration::from_secs(30);

type Key = [u8; 32];
type Outcome = std::result::Result<TokenSet, Reason>;

/// The outcome of [`Refresher::refresh`].
#[derive(Clone, Debug)]
#[non_exhaustive]
pub struct Refreshed {
    /// The new tokens.
    pub tokens: TokenSet,
    /// `true` when another caller made the WorkOS call and these are its tokens.
    pub reused: bool,
}

/// One refresh of one refresh token: in flight, or finished less than [`REUSE_WINDOW`] ago.
struct Flight {
    started: Instant,
    outcome: Arc<OnceCell<Outcome>>,
}

/// Single-flight refresh, per refresh token. A container singleton.
pub struct Refresher {
    workos: Workos,
    flights: Mutex<HashMap<Key, Flight>>,
}

impl Refresher {
    /// A refresher over the given service.
    pub fn new(workos: Workos) -> Self {
        Self {
            workos,
            flights: Mutex::new(HashMap::new()),
        }
    }

    /// Exchanges `tokens.refresh_token` for new tokens, or returns what a concurrent (or recent)
    /// caller with the same refresh token got.
    ///
    /// The new [`TokenSet`] carries the impersonator WorkOS returned with it.
    ///
    /// # Errors
    ///
    /// [`Error::Session`] with [`Reason::RefreshTokenRevoked`] when WorkOS rejects the refresh
    /// token (`invalid_grant`), and [`Reason::RefreshFailed`] for any other failure. Either way the
    /// session is over (Q15): log the user out.
    pub async fn refresh(&self, tokens: &TokenSet) -> Result<Refreshed> {
        let outcome = self.flight(tokens.refresh_token.expose());
        let mut called = false;
        let result = outcome
            .get_or_init(|| {
                called = true;
                self.call(tokens)
            })
            .await
            .clone();
        result
            .map(|tokens| Refreshed {
                tokens,
                reused: !called,
            })
            .map_err(Error::Session)
    }

    /// The flight for `refresh_token`, joining one that is in flight or recent. Drops flights that
    /// finished more than [`REUSE_WINDOW`] ago.
    fn flight(&self, refresh_token: &str) -> Arc<OnceCell<Outcome>> {
        let key: Key = Sha256::digest(refresh_token.as_bytes()).into();
        let mut flights = self.flights.lock().unwrap_or_else(PoisonError::into_inner);
        flights.retain(|_, flight| {
            flight.started.elapsed() < REUSE_WINDOW || !flight.outcome.initialized()
        });
        let flight = flights.entry(key).or_insert_with(|| Flight {
            started: Instant::now(),
            outcome: Arc::new(OnceCell::new()),
        });
        Arc::clone(&flight.outcome)
    }

    /// The one WorkOS call of a flight.
    async fn call(&self, tokens: &TokenSet) -> Outcome {
        let params = AuthenticateWithRefreshTokenParams::new(tokens.refresh_token.clone());
        match self
            .workos
            .client()
            .user_management()
            .authenticate_with_refresh_token(params)
            .await
        {
            Ok(response) => Ok(TokenSet::new(response.access_token, response.refresh_token)
                .with_impersonator(response.impersonator)),
            Err(error) => {
                let error = Error::from(error);
                tracing::warn!(%error, "laravel-rust-workos: refreshing the WorkOS session failed");
                Err(if error.is_invalid_grant() {
                    Reason::RefreshTokenRevoked
                } else {
                    Reason::RefreshFailed
                })
            }
        }
    }
}

impl std::fmt::Debug for Refresher {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Refresher")
            .field("workos", &self.workos)
            .finish_non_exhaustive()
    }
}

#[cfg(all(test, feature = "testing"))]
mod tests {
    use std::time::Duration;

    use http::Method;

    use super::*;
    use crate::config::WorkosConfig;
    use crate::testing::{FakeWorkos, Outcome as FakeOutcome, TokenBuilder};

    const AUTHENTICATE: &str = "/user_management/authenticate";

    fn refresher(fake: &FakeWorkos) -> Arc<Refresher> {
        let workos = fake.workos(&WorkosConfig::default()).expect("fake workos");
        Arc::new(Refresher::new(workos))
    }

    /// Ten callers with the same refresh token, all in flight while WorkOS answers slowly: one
    /// WorkOS call, ten copies of its tokens.
    #[tokio::test]
    async fn concurrent_callers_share_one_refresh() {
        let fake = FakeWorkos::new("client_test").refresh_latency(Duration::from_millis(50));
        let tokens = fake.issue(TokenBuilder::new("user_01").expired());
        let refresher = refresher(&fake);

        let mut set = tokio::task::JoinSet::new();
        for _ in 0..10 {
            let refresher = Arc::clone(&refresher);
            let tokens = tokens.clone();
            set.spawn(async move { refresher.refresh(&tokens).await });
        }
        let results = set.join_all().await;

        assert_eq!(fake.count(Method::POST, AUTHENTICATE), 1);
        let first = results[0].as_ref().expect("refreshed").tokens.clone();
        assert_ne!(first.refresh_token.expose(), tokens.refresh_token.expose());
        let mut callers = 0;
        for result in results {
            let got = result.expect("every caller gets the new tokens");
            callers += usize::from(!got.reused);
            assert_eq!(
                got.tokens.access_token.expose(),
                first.access_token.expose()
            );
            assert_eq!(
                got.tokens.refresh_token.expose(),
                first.refresh_token.expose()
            );
        }
        assert_eq!(callers, 1, "exactly one caller made the WorkOS call");
    }

    #[tokio::test]
    async fn a_later_caller_in_the_window_reuses_the_outcome() {
        let fake = FakeWorkos::new("client_test");
        let tokens = fake.issue(TokenBuilder::new("user_01").expired());
        let refresher = refresher(&fake);

        let first = refresher.refresh(&tokens).await.expect("refreshed");
        let second = refresher.refresh(&tokens).await.expect("reused");
        assert_eq!(fake.count(Method::POST, AUTHENTICATE), 1);
        assert!(!first.reused);
        assert!(second.reused);
        assert_eq!(
            first.tokens.access_token.expose(),
            second.tokens.access_token.expose()
        );

        // The rotated token is its own flight.
        refresher
            .refresh(&first.tokens)
            .await
            .expect("refreshed again");
        assert_eq!(fake.count(Method::POST, AUTHENTICATE), 2);
    }

    #[tokio::test]
    async fn failures_map_to_reasons() {
        let fake = FakeWorkos::new("client_test");
        let refresher = refresher(&fake);

        fake.next_refresh(FakeOutcome::InvalidGrant);
        let revoked = fake.issue(TokenBuilder::new("user_01"));
        assert!(matches!(
            refresher.refresh(&revoked).await,
            Err(Error::Session(Reason::RefreshTokenRevoked))
        ));

        fake.next_refresh(FakeOutcome::ServerError);
        let outage = fake.issue(TokenBuilder::new("user_01"));
        assert!(matches!(
            refresher.refresh(&outage).await,
            Err(Error::Session(Reason::RefreshFailed))
        ));
    }

    #[tokio::test]
    async fn the_new_tokens_carry_the_impersonator_workos_returned() {
        let fake = FakeWorkos::new("client_test");
        let tokens = fake
            .issue(TokenBuilder::new("user_01").impersonator("admin@example.com", Some("support")));
        let refreshed = refresher(&fake).refresh(&tokens).await.expect("refreshed");
        let impersonator = refreshed.tokens.impersonator.expect("an impersonator");
        assert_eq!(impersonator.email, "admin@example.com");
        assert_eq!(impersonator.reason.as_deref(), Some("support"));
    }
}
