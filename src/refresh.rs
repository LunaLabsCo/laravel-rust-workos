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
//! The WorkOS call runs as a detached task (in the caller's application context, like
//! `laravel::task::spawn`), not in the request that started it: if that client disconnects and its
//! request future is dropped, the call still finishes and hands the rotated tokens to the next
//! caller, instead of that caller presenting the already-rotated refresh token again.
//!
//! It is process-local; servers that share sessions without sticky routing can still race (F4 adds
//! a cache lock).
//!
//! **Failure policy (Q15, PHP behaviour):** any failed refresh (`invalid_grant`, a WorkOS error or
//! outage) ends the session: the caller logs the user out. `WORKOS_REFRESH_OUTAGE=keep`
//! ([`RefreshOutage::Keep`](crate::config::RefreshOutage::Keep), answer B to Q21) changes one case:
//! when WorkOS is down (a `5xx`, a `429`, a timeout or a connection failure), the session
//! middleware keeps the session and answers `503` instead; a rejected refresh token still logs out.
//!
//! An outage's outcome is shared only with the callers already waiting for that call. Once it has
//! finished, the next caller with the same refresh token tries WorkOS again, so one failed call
//! doesn't answer `503` for the whole [`REUSE_WINDOW`].

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use laravel::context::Context;
use sha2::{Digest, Sha256};
use tokio::sync::watch;
use tracing::Instrument;
use workos::resources::user_management::AuthenticateWithRefreshTokenParams;

use crate::client::Workos;
use crate::error::{Error, Reason, Result};
use crate::session::TokenSet;

/// How long a finished refresh's outcome is handed to later callers with the same refresh token.
pub const REUSE_WINDOW: Duration = Duration::from_secs(30);

type Key = [u8; 32];
type Outcome = std::result::Result<TokenSet, Failure>;

/// Why a refresh failed: the [`Reason`], and whether WorkOS was unavailable.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Failure {
    /// [`Reason::RefreshTokenRevoked`] or [`Reason::RefreshFailed`].
    pub(crate) reason: Reason,
    /// WorkOS answered `5xx` or `429`, or couldn't be reached: the refresh token may still be good.
    pub(crate) outage: bool,
}

impl Failure {
    fn failed() -> Self {
        Self {
            reason: Reason::RefreshFailed,
            outage: false,
        }
    }

    /// Classifies a failed refresh call.
    fn of(error: &Error) -> Self {
        if error.is_invalid_grant() {
            return Self {
                reason: Reason::RefreshTokenRevoked,
                outage: false,
            };
        }
        Self {
            reason: Reason::RefreshFailed,
            outage: error.is_outage(),
        }
    }
}

/// The outcome of [`Refresher::refresh`].
#[derive(Clone, Debug)]
#[non_exhaustive]
pub struct Refreshed {
    /// The new tokens.
    pub tokens: TokenSet,
    /// `true` when another caller already received these tokens. Exactly one caller per WorkOS
    /// call gets `false` (the first to see the outcome, usually the one that started the call), so
    /// it alone dispatches `SessionRefreshed`, even when the starter was dropped mid-call.
    pub reused: bool,
}

/// One refresh of one refresh token: in flight, or finished less than [`REUSE_WINDOW`] ago.
struct Flight {
    started: Instant,
    /// `None` while the detached call runs; closed without a value if the call panicked.
    outcome: watch::Receiver<Option<Outcome>>,
    /// Set by the first caller that takes the outcome (see [`Refreshed::reused`]).
    claimed: Arc<AtomicBool>,
}

impl Flight {
    fn finished(&self) -> bool {
        self.outcome.borrow().is_some() || self.outcome.has_changed().is_err()
    }

    /// Whether a later caller may take this flight's outcome: while it is in flight, and for
    /// [`REUSE_WINDOW`] after it started unless WorkOS was down (the next caller retries).
    fn reusable(&self) -> bool {
        if !self.finished() {
            return true;
        }
        let outage = matches!(&*self.outcome.borrow(), Some(Err(failure)) if failure.outage);
        !outage && self.started.elapsed() < REUSE_WINDOW
    }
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
        self.refresh_or_fail(tokens)
            .await
            .map_err(|failure| Error::Session(failure.reason))
    }

    /// [`refresh`](Self::refresh), keeping whether a failure was an outage.
    pub(crate) async fn refresh_or_fail(
        &self,
        tokens: &TokenSet,
    ) -> std::result::Result<Refreshed, Failure> {
        let (mut outcome, claimed) = self.flight(tokens);
        let outcome = match outcome.wait_for(Option::is_some).await {
            Ok(outcome) => outcome.clone().unwrap_or_else(|| Err(Failure::failed())),
            // The detached call panicked before publishing an outcome.
            Err(_) => Err(Failure::failed()),
        };
        outcome.map(|tokens| Refreshed {
            tokens,
            reused: claimed.swap(true, Ordering::AcqRel),
        })
    }

    /// The flight for `tokens.refresh_token`, joining one that is in flight or recent, or starting
    /// one. Drops flights that finished more than [`REUSE_WINDOW`] ago, and finished outages.
    fn flight(&self, tokens: &TokenSet) -> (watch::Receiver<Option<Outcome>>, Arc<AtomicBool>) {
        let key: Key = Sha256::digest(tokens.refresh_token.expose().as_bytes()).into();
        let mut flights = self.flights.lock().unwrap_or_else(PoisonError::into_inner);
        flights.retain(|_, flight| flight.reusable());
        let flight = flights.entry(key).or_insert_with(|| {
            let (sender, outcome) = watch::channel(None);
            self.start(tokens, sender);
            Flight {
                started: Instant::now(),
                outcome,
                claimed: Arc::new(AtomicBool::new(false)),
            }
        });
        (flight.outcome.clone(), Arc::clone(&flight.claimed))
    }

    /// Starts the one WorkOS call of a flight as a detached task that publishes its outcome to
    /// `sender`, whether or not the caller that started it is still waiting. The task runs in the
    /// caller's application context (Laravel's HTTP client needs one) and tracing span.
    fn start(&self, tokens: &TokenSet, sender: watch::Sender<Option<Outcome>>) {
        let call = Self::call(self.workos.clone(), tokens.clone());
        let task = async move {
            sender.send_replace(Some(call.await));
        }
        .instrument(tracing::Span::current());
        drop(match Context::current() {
            Some(context) => tokio::spawn(context.scope(task)),
            // Outside the application the transport fails with `OutsideApplication`; the outcome
            // is still published.
            None => tokio::spawn(task),
        });
    }

    /// The one WorkOS call of a flight.
    async fn call(workos: Workos, tokens: TokenSet) -> Outcome {
        let params = AuthenticateWithRefreshTokenParams::new(tokens.refresh_token.clone());
        match workos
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
                Err(Failure::of(&error))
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

    /// The caller that started the WorkOS call is dropped mid-call (its client disconnected): the
    /// call still finishes, and the next caller gets the rotated tokens without a second call.
    #[tokio::test]
    async fn a_dropped_starter_does_not_cancel_the_refresh() {
        let fake = FakeWorkos::new("client_test").refresh_latency(Duration::from_millis(50));
        let tokens = fake.issue(TokenBuilder::new("user_01").expired());
        let refresher = refresher(&fake);

        let starter = refresher.refresh(&tokens);
        assert!(
            tokio::time::timeout(Duration::from_millis(10), starter)
                .await
                .is_err(),
            "still in flight when dropped"
        );
        assert_eq!(fake.count(Method::POST, AUTHENTICATE), 1);

        let second = refresher
            .refresh(&tokens)
            .await
            .expect("the rotated tokens");
        assert_eq!(fake.count(Method::POST, AUTHENTICATE), 1);
        assert_ne!(
            second.tokens.refresh_token.expose(),
            tokens.refresh_token.expose()
        );
        assert!(
            !second.reused,
            "the first caller to see the outcome claims it"
        );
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
    async fn an_outage_is_not_reused_once_finished_but_a_rejection_is() {
        let fake = FakeWorkos::new("client_test");
        let refresher = refresher(&fake);

        let tokens = fake.issue(TokenBuilder::new("user_01").expired());
        fake.next_refresh(FakeOutcome::ServerError);
        let outage = refresher.refresh_or_fail(&tokens).await.unwrap_err();
        assert_eq!(
            outage,
            Failure {
                reason: Reason::RefreshFailed,
                outage: true
            }
        );
        // The next caller tries WorkOS again, and gets the tokens.
        refresher
            .refresh(&tokens)
            .await
            .expect("refreshed after the outage");
        assert_eq!(fake.count(Method::POST, AUTHENTICATE), 2);

        fake.next_refresh(FakeOutcome::Timeout);
        let timed_out = fake.issue(TokenBuilder::new("user_01"));
        assert!(
            refresher
                .refresh_or_fail(&timed_out)
                .await
                .unwrap_err()
                .outage
        );

        let revoked = fake.issue(TokenBuilder::new("user_01"));
        fake.next_refresh(FakeOutcome::InvalidGrant);
        let rejection = refresher.refresh_or_fail(&revoked).await.unwrap_err();
        assert!(!rejection.outage);
        assert_eq!(rejection.reason, Reason::RefreshTokenRevoked);
        let calls = fake.count(Method::POST, AUTHENTICATE);
        refresher.refresh_or_fail(&revoked).await.unwrap_err();
        assert_eq!(
            fake.count(Method::POST, AUTHENTICATE),
            calls,
            "a rejection is reused"
        );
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
