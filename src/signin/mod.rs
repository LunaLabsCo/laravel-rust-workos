//! Your own sign-in screens, with WorkOS User Management behind them (`signin` feature).
//!
//! The app renders every page; the crate turns what those pages post into WorkOS calls, keeps the
//! multi-step state, and signs the user in through the same path as the AuthKit callback. The
//! design is `docs/design/custom-signin.md`.
//!
//! The README's "Your own sign-in screens" walks through it: the routes, each step's page, the
//! settings, the WorkOS dashboard, and testing against `FakeWorkos`. This module has:
//!
//! - [`PendingSignIn`]: the pending step (verify email, TOTP, organization, …), as an extractor;
//! - [`props`]: the sign-in page's props, a stable contract;
//! - [`SignInError`]: WorkOS's sign-in errors mapped to field errors;
//! - [`SigninConfig`](crate::config::SigninConfig): the `WORKOS_SIGNIN_*` settings, checked at boot;
//! - [`send_reset_link`], [`create_password_reset`] (no request: a console command, a job) and
//!   [`reset_password`]: password reset.
//!
//! **The library calls** sign in from the app's own handlers, and the routes are built on them.
//! Each returns an [`Outcome`] (signed in, or the next step) or a [`SignInError`]:
//!
//! | Call | Route |
//! | --- | --- |
//! | [`password`] | `POST {prefix}/login` |
//! | [`register`] | `POST {prefix}/register` |
//! | [`verify_email`] | `POST {prefix}/email/verify` |
//! | [`send_magic_code`], [`magic_code`] | `POST {prefix}/magic-code`, `/magic-code/verify` |
//! | [`select_organization`] | `POST {prefix}/organization` |
//! | [`two_factor`] | `POST {prefix}/two-factor-challenge` |
//! | [`radar_challenge`] | `POST {prefix}/radar-challenge` |
//!
//! `sso_required` and `organization_authentication_methods_required` come back as
//! [`SignInError::SsoRequired`] and [`SignInError::AuthMethodsRequired`]; the routes follow them
//! (an SSO login, or the login page with the allowed methods).
//!
//! [`invitation`] looks up a WorkOS invitation for the app's invite page; `register`, `password`
//! and `send_magic_code` accept its token, and so does `GET {prefix}/login` (AuthKit or a
//! provider accepts it there). [`InvitationAccepted`] follows the sign-in on every path.
//!
//! **Radar**: [`password`], [`register`] and [`send_magic_code`] take the `signals_id` of
//! Radar's browser package, every call sends the visitor's IP and user agent, and
//! `radar_auth_attempt_id` goes from `create_user` and `create_magic_auth` to the grant that
//! follows. A blocked attempt (`policy_denied`) is [`SignInError::PolicyDenied`], a generic
//! refusal.
//!
//! `DELETE {prefix}/pending` forgets a pending sign-in ("use another account").

// The crate-internal halves (classify, the pending store) are for the routes of C2–C8.
#![allow(dead_code, reason = "the sign-in routes (C2–C8) call these")]

mod codes;
pub(crate) mod config;
mod continuation;
mod error;
mod events;
mod invitation;
mod organization;
mod outcome;
mod password;
mod pending;
mod props;
mod radar;
mod register;
mod reset;
mod two_factor;

pub use self::codes::{CodeSignIn, MagicCodeRequest, magic_code, send_magic_code, verify_email};
pub use self::continuation::{Factor, Organization, Step};
pub use self::error::{AuthMethods, FailedPasswordRule, SignInError};
pub use self::events::{InvitationAccepted, MagicCodeCreated, PasswordResetLinkCreated};
pub use self::invitation::{Invitation, invitation};
pub use self::organization::{OrganizationSelection, select_organization};
pub use self::outcome::{Done, Next, Outcome};
pub use self::password::{PasswordSignIn, password};
pub use self::pending::{PENDING_KEY, PENDING_TTL, PendingSignIn, TotpEnrolment};
pub use self::props::{AUTH_METHODS_FLASH, Methods, Props, props};
pub use self::radar::{RadarSignIn, radar_challenge};
pub use self::register::{Registration, register};
pub use self::reset::{PasswordReset, create_password_reset, reset_password, send_reset_link};
pub use self::two_factor::{TwoFactorSignIn, two_factor};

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
pub(crate) use self::outcome::{finish, finish_with, invitation_accepted, next, pend};
#[allow(
    unused_imports,
    reason = "used by the sign-in routes (C2+) and the tests"
)]
pub(crate) use self::pending::{MAX_FAILURES, PendingState, forget, load, now, store, take};
