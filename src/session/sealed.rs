//! session-sealed (v0.3): the WorkOS tokens and a slim profile live in a sealed cookie.
//!
//! **Not implemented in 0.1:** the middleware, the guard and [`encrypt_cookies_except`] panic.
//! This page documents the planned design.
//!
//! [`SealedSession`] runs globally: it unseals `wos-session` (trying the current cookie password,
//! then each previous one, and re-sealing under the current one), verifies, refreshes an expired
//! token, and sets the re-sealed cookie on the response. Routes then use
//! `Authenticate::via::<WorkosGuard>()`; [`WorkosGuard`] returns a [`Member<WorkosUser>`] from
//! the verified state, with no store lookup (Q13, Q14).
//!
//! Any verification or refresh failure clears the cookie and treats the request as a guest (Q15).
//!
//! The cookies must not go through the framework's `EncryptCookies`. The provider replaces it with
//! `EncryptCookies::except(["wos-session", "wos-pending"])`; apps that set their own except-list
//! use [`encrypt_cookies_except`].

// S1–S3 (v0.3) stubs: the bodies are `todo!()`, so their parameters are unused.
#![allow(unused_variables)]

use laravel::auth::RequestGuard;
use laravel::cookie::EncryptCookies;
use laravel::http::{Middleware, Next, Request, Response};

use crate::member::Member;
use crate::store::WorkosUser;

/// The global middleware for session-sealed.
#[derive(Clone, Copy, Debug, Default)]
pub struct SealedSession;

impl Middleware for SealedSession {
    async fn handle(&self, request: Request, next: Next) -> laravel::Result<Response> {
        todo!("S1/S2: unseal (password rotation) → verify → refresh → re-seal on the response")
    }
}

/// The request guard for session-sealed: `Authenticate::via::<WorkosGuard>()`.
#[derive(Clone, Copy, Debug, Default)]
pub struct WorkosGuard;

impl RequestGuard for WorkosGuard {
    type User = Member<WorkosUser>;

    async fn user(&self, request: &Request) -> laravel::Result<Option<Member<WorkosUser>>> {
        todo!("S1: the verified state SealedSession stored on the request")
    }
}

/// `EncryptCookies` that skips our cookies plus `extra`, for apps with their own except-list.
pub fn encrypt_cookies_except<I, N>(extra: I) -> EncryptCookies
where
    I: IntoIterator<Item = N>,
    N: Into<String>,
{
    todo!("S3: EncryptCookies::except(ours ∪ extra)")
}
