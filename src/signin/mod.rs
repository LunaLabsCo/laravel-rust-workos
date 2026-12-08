//! Your own sign-in screens, with WorkOS User Management behind them (`signin` feature).
//!
//! The app renders every page; the crate turns what those pages post into WorkOS calls, keeps the
//! multi-step state, and signs the user in through the same path as the AuthKit callback. The
//! design is `docs/design/custom-signin.md`.
//!
//! **0.2 work in progress (unit C1, the core).** This module has the pieces the routes build on:
//!
//! - [`PendingSignIn`]: the pending step (verify email, TOTP, organization, …), as an extractor;
//! - [`props`]: the sign-in page's props, a stable contract;
//! - [`SignInError`]: WorkOS's sign-in errors mapped to field errors;
//! - [`SigninConfig`](crate::config::SigninConfig): the `WORKOS_SIGNIN_*` settings, checked at boot;
//! - [`send_reset_link`] and [`reset_password`]: password reset (C5).
//!
//! The routes (`POST {prefix}/login`, `/register`, …) and the library calls (`signin::password`,
//! …) come in the next units.

// The crate-internal halves (classify, the pending store) are for the routes of C2–C8.
#![allow(dead_code, reason = "the sign-in routes (C2–C8) call these")]

pub(crate) mod config;
mod continuation;
mod error;
mod events;
mod pending;
mod props;
mod reset;

pub use self::continuation::{Factor, Organization, Step};
pub use self::error::{AuthMethods, SignInError};
pub use self::events::{MagicCodeCreated, PasswordResetLinkCreated};
pub use self::pending::{PENDING_KEY, PENDING_TTL, PendingSignIn, TotpEnrolment};
pub use self::props::{AUTH_METHODS_FLASH, Methods, Props, props};
pub use self::reset::{reset_password, send_reset_link};

#[allow(
    unused_imports,
    reason = "used by the sign-in routes (C2+) and the tests"
)]
pub(crate) use self::continuation::Continuation;
#[allow(
    unused_imports,
    reason = "used by the sign-in routes (C2+) and the tests"
)]
pub(crate) use self::error::{Action, classify};
#[allow(
    unused_imports,
    reason = "used by the sign-in routes (C2+) and the tests"
)]
pub(crate) use self::pending::{MAX_FAILURES, PendingState, forget, load, now, store, take};
