//! Account passthroughs (W6, v0.2, PHP parity): password reset, email change, account deletion.
//! They will be registered under `{prefix}/account` in the `web` group, for signed-in members.
//!
//! Not implemented in 0.1: the module is private and nothing routes to it.

#![allow(dead_code, unused_variables)]

use laravel::http::{Request, Response};

/// `POST {prefix}/account/password`: sends a WorkOS password-reset email to the member.
pub async fn send_password_reset(request: Request) -> laravel::Result<Response> {
    todo!("W6")
}

/// `POST {prefix}/account/email`: starts an email change (WorkOS sends a code to the new address).
pub async fn send_email_change(request: Request) -> laravel::Result<Response> {
    todo!("W6")
}

/// `POST {prefix}/account/email/confirm`: confirms the email change with the code.
pub async fn confirm_email_change(request: Request) -> laravel::Result<Response> {
    todo!("W6")
}

/// `POST {prefix}/account/delete`: revokes the session, deletes the WorkOS user, logs out.
pub async fn delete_account(request: Request) -> laravel::Result<Response> {
    todo!("W6")
}
