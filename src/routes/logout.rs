use laravel::http::{Request, Response};

/// `POST {prefix}/logout`: reads the session ID from the verified token (an expired token still
/// works), logs out locally (reading the tokens *before* `Auth::logout()`, which invalidates the
/// session; or expiring the sealed cookie), dispatches [`SignedOut`](crate::events::SignedOut), and
/// redirects to WorkOS's logout URL (Q17), which returns to `WORKOS_LOGOUT_REDIRECT`.
pub async fn logout(request: Request) -> laravel::Result<Response> {
    todo!("U6")
}
