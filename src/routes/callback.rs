use laravel::http::{Request, Response};

/// `GET {prefix}/callback`: checks `state` in constant time (403 on mismatch, like PHP),
/// exchanges the code with PKCE (passing `ip_address`/`user_agent`), syncs the user into the store,
/// logs them in, stores the [`TokenSet`](crate::session::TokenSet), dispatches
/// [`SignedIn`](crate::events::SignedIn) (and [`UserRegistered`](crate::events::UserRegistered)
/// for a new user), then redirects to the previous URL or `WORKOS_HOME`.
pub async fn callback(request: Request) -> laravel::Result<Response> {
    todo!("U6")
}
