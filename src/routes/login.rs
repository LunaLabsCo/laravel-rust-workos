use laravel::http::{Request, Response};

/// `GET {prefix}/login`: stores a [`LoginState`](crate::session::LoginState) (random state, PKCE
/// verifier, same-origin previous URL) and redirects to AuthKit (`provider=authkit`), or returns
/// an Inertia location. Query parameters such as `screen_hint`, `organization_id` and
/// `login_hint` pass through.
pub async fn login(request: Request) -> laravel::Result<Response> {
    todo!("U6: pkce_authorization_url + stash state (session or wos-pending cookie)")
}
