use laravel::http::{IntoResponse, Redirect, Request, Response, StatusCode};
use laravel::session::Session;

/// `DELETE {prefix}/pending` (`signin` feature): "use another account". Forgets the pending
/// sign-in, if any, and goes back to the login page
/// ([`Pages::login`](crate::config::Pages::login)) with a `303`, or answers `204` to a request
/// that expects JSON.
pub async fn forget_pending(request: Request) -> laravel::Result<Response> {
    if let Some(session) = request.extension::<Session>() {
        crate::signin::forget(session);
    }
    if request.expects_json() {
        return Ok(Response::new("").with_status(StatusCode::NO_CONTENT));
    }
    let login = crate::routes::config().signin.pages.login().to_owned();
    Ok(Redirect::to(login)
        .status(StatusCode::SEE_OTHER)
        .into_response())
}
