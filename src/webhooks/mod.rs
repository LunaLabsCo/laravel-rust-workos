//! WorkOS webhooks (v0.2): `POST /webhooks/workos`, outside every middleware group.
//!
//! **Not implemented in 0.1:** the route isn't registered, and [`handle`], [`verify`],
//! [`EventSync::apply`], [`events::dispatch`] and [`poller::poll_once`] panic. This module
//! documents the planned design.
//!
//! The handler verifies the `WorkOS-Signature` header over the raw body (180 s tolerance, 400 on
//! failure), applies user changes to the store inline through [`EventSync`] (a store error is a 5xx,
//! so WorkOS retries; Q9), then dispatches typed [`events`] in the background. The Events API
//! [`poller`] feeds the same [`EventSync::apply`] (Q8).

// W1–W4 (v0.2) stubs: the bodies are `todo!()`, so parameters and fields are unused.
#![allow(unused_variables, dead_code)]

use laravel::http::{Request, Response};

pub mod events;
pub mod poller;
mod sync;

pub use self::sync::EventSync;

/// The header WorkOS signs webhooks with.
pub const SIGNATURE_HEADER: &str = "WorkOS-Signature";

/// `POST {webhooks.path}`: verify, apply, dispatch. 404 until `WORKOS_WEBHOOK_SECRET` is set.
pub async fn handle(request: Request) -> laravel::Result<Response> {
    todo!(
        "W1: raw body + WebhookVerifier::construct_event → EventSync::apply → dispatch_background"
    )
}

/// Verifies a webhook body against the signature header and returns the event envelope.
pub fn verify(
    secret: &str,
    signature_header: &str,
    body: &str,
) -> crate::Result<workos::EventSchema> {
    todo!("W1: workos::WebhookVerifier::new(secret).construct_event(..)")
}
