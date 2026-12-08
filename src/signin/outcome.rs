//! [`Outcome`]: what a sign-in call led to, and the two tails every flow shares: a continuation
//! becomes a pending sign-in ([`pend`]), and a successful grant signs the user in ([`finish`]).

use laravel::http::{IntoResponse, Json, Redirect, Request, Response};
use laravel::session::Session;
use serde_json::Value;
use workos::AuthenticateResponse;

use super::continuation::{Continuation, Step};
use super::error::SignInError;
use super::events::InvitationAccepted;
use super::invitation::Invitation;
use super::pending::{self, PendingSignIn, PendingState};
use crate::store::Refused;

/// What a sign-in call ([`signin::password`](super::password), …) led to.
///
/// Both halves answer the way the sign-in routes do, through
/// [`into_response`](Self::into_response): a redirect for a browser or Inertia, JSON for a client
/// that expects it.
///
/// ```ignore
/// match signin::password(request, &input.email, &input.password).await? {
///     Outcome::SignedIn(_) => Ok(Redirect::to(invite_page).into_response()),
///     // A step (`Outcome::Pending`), or what a later version adds: the crate's own answer.
///     other => Ok(other.into_response()),
/// }
/// ```
#[derive(Debug)]
#[non_exhaustive]
pub enum Outcome {
    /// The user is signed in.
    SignedIn(Done),
    /// Another step comes first (verify the email, a TOTP code, …). The pending sign-in is in the
    /// session; the step's own route finishes it.
    Pending(Next),
}

impl Outcome {
    /// The response the sign-in routes give: see [`Done::into_response`] and
    /// [`Next::into_response`].
    pub fn into_response(self) -> Response {
        match self {
            Self::SignedIn(done) => done.into_response(),
            Self::Pending(next) => next.into_response(),
        }
    }
}

/// A finished sign-in, and where it goes next.
#[derive(Debug)]
pub struct Done {
    redirect: String,
    json: bool,
}

impl Done {
    /// Where the user goes: the `return_to` the call was given, else the page a guest tried to
    /// visit before `Authenticate` sent them to log in (`Redirect::intended`), else `WORKOS_HOME`.
    pub fn redirect(&self) -> &str {
        &self.redirect
    }

    /// A `302` to [`redirect`](Self::redirect), or `200 {"next": null, "redirect": "…"}` for a
    /// request that expects JSON.
    pub fn into_response(self) -> Response {
        if self.json {
            return Json(serde_json::json!({ "next": null, "redirect": self.redirect }))
                .into_response();
        }
        Redirect::to(self.redirect).into_response()
    }
}

/// A sign-in waiting for another step.
#[derive(Debug)]
pub struct Next {
    // Boxed: the pending state is large next to `Done`.
    pending: Box<PendingSignIn>,
    page: String,
    /// A `status` to flash with the redirect (and add to the JSON), such as "We sent a code".
    status: Option<String>,
    json: Option<Value>,
}

impl Next {
    /// The step.
    pub fn step(&self) -> Step {
        self.pending.step()
    }

    /// The pending sign-in, as the step's page sees it.
    pub fn pending(&self) -> &PendingSignIn {
        &self.pending
    }

    /// The app's page for the step ([`Pages::for_step`](crate::config::Pages::for_step)).
    pub fn page(&self) -> &str {
        &self.page
    }

    /// A `302` to the step's [`page`](Self::page), or, for a request that expects JSON,
    /// `200` with the page's [`props`](super::props) and `next`: the step, such as
    /// `{"next": "verify-email", "step": "verify-email", "email": …}` (Fortify's
    /// `{"two_factor": true}`, for every step). A step that sent something (a magic code) also
    /// flashes its `status`, or adds it to the JSON.
    pub fn into_response(self) -> Response {
        if let Some(body) = self.json {
            return Json(body).into_response();
        }
        let mut redirect = Redirect::to(self.page);
        if let Some(status) = self.status {
            redirect = redirect.with("status", status);
        }
        redirect.into_response()
    }
}

/// The session a sign-in call needs, or a server error naming the fix.
pub(crate) fn session_of(request: &Request) -> Result<Session, SignInError> {
    request.extension::<Session>().cloned().ok_or_else(|| {
        SignInError::Framework(laravel::Error::msg(
            "laravel-rust-workos: a sign-in call needs the session: register its route in the `web` group",
        ))
    })
}

/// `return_to` if it is same-origin. Anything else is the app's bug: a server error, never an
/// open redirect.
pub(crate) fn check_return_to(
    request: &Request,
    return_to: Option<String>,
) -> Result<Option<String>, SignInError> {
    let Some(url) = return_to else {
        return Ok(None);
    };
    crate::routes::same_origin(&url, &request.origin())
        .map(Some)
        .ok_or_else(|| {
            SignInError::Framework(laravel::Error::msg(format!(
                "laravel-rust-workos: `return_to({url:?})` must be a path or a URL on this app"
            )))
        })
}

/// Stores the pending sign-in for `continuation` (replacing any other) and answers with its step.
/// `email` is the address the visitor typed, for bodies that name none. What an earlier step
/// carried (`return_to`, the invitation, Radar's attempt) comes along from `previous`; a first
/// call passes its own `return_to` instead.
pub(crate) async fn pend(
    request: &Request,
    session: &Session,
    continuation: Continuation,
    email: &str,
    previous: Option<&PendingState>,
    return_to: Option<String>,
) -> Result<Next, SignInError> {
    let mut state = PendingState::from_continuation(continuation, email, pending::now());
    state.return_to = return_to;
    if let Some(previous) = previous {
        state.return_to.clone_from(&previous.return_to);
        state
            .invitation_token
            .clone_from(&previous.invitation_token);
        state.invitation.clone_from(&previous.invitation);
        state
            .radar_auth_attempt_id
            .clone_from(&previous.radar_auth_attempt_id);
    }
    pending::store(session, &state);
    next(request, state, None).await
}

/// The answer that sends the visitor to `state`'s step, which the caller has stored, with
/// `status` to flash if any.
pub(crate) async fn next(
    request: &Request,
    state: PendingState,
    status: Option<&str>,
) -> Result<Next, SignInError> {
    let page = crate::routes::config()
        .signin
        .pages
        .for_step(state.step)
        .to_owned();
    let pending = Box::new(PendingSignIn::new(state));
    let json = if request.expects_json() {
        let props = super::props(request, Some(&pending))
            .await
            .map_err(SignInError::Framework)?;
        let mut body = serde_json::to_value(props).map_err(|e| SignInError::Framework(e.into()))?;
        body["next"] = Value::from(pending.step().as_str());
        if let Some(status) = status {
            body["status"] = Value::from(status);
        }
        Some(body)
    } else {
        None
    };
    Ok(Next {
        pending,
        page,
        status: status.map(str::to_owned),
        json,
    })
}

/// Signs in the user WorkOS just authenticated: forgets the pending sign-in, then runs the
/// callback's tail ([`complete_sign_in`](crate::routes::complete::complete_sign_in)), and picks
/// where to go: `return_to`, else the intended URL, else `WORKOS_HOME` (Breeze's
/// `redirect()->intended(..)`). An invitation the pending sign-in carried dispatches
/// [`InvitationAccepted`] after `SignedIn`.
pub(crate) async fn finish(
    request: Request,
    session: &Session,
    response: AuthenticateResponse,
    return_to: Option<String>,
) -> Result<Done, SignInError> {
    let invitation = pending::load(session).and_then(|state| state.invitation);
    finish_with(request, session, response, return_to, invitation).await
}

/// [`finish`], for a first call that checked `invitation` itself (no pending sign-in holds it).
pub(crate) async fn finish_with(
    request: Request,
    session: &Session,
    response: AuthenticateResponse,
    return_to: Option<String>,
    invitation: Option<Invitation>,
) -> Result<Done, SignInError> {
    let json = request.expects_json();
    let origin = request.origin();
    let workos_id = response.user.id.clone();
    let email = response.user.email.clone();
    pending::forget(session);
    let user_id = crate::routes::complete::complete_sign_in(request, session, response)
        .await
        .map_err(|error| match error.downcast_ref::<Refused>() {
            Some(refused) => SignInError::Refused(refused.message().to_owned()),
            None => SignInError::Framework(error),
        })?;
    if let Some(invitation) = invitation {
        invitation_accepted(invitation, &email, workos_id, user_id)
            .await
            .map_err(SignInError::Framework)?;
    }
    // Like `Redirect::intended`, the intended URL is used up only when it is the one used.
    let redirect = return_to
        .or_else(|| {
            session
                .pull::<String>(crate::routes::INTENDED_KEY)
                .and_then(|url| crate::routes::same_origin(&url, &origin))
        })
        .unwrap_or_else(|| crate::routes::config().home);
    Ok(Done { redirect, json })
}

/// Dispatches [`InvitationAccepted`] for a sign-in that carried `invitation`, when the user who
/// signed in (`email`) is the one invited. The custom routes checked the email before the grant;
/// a login through AuthKit or a provider (`GET {prefix}/login?invitation_token=`) is checked here,
/// as WorkOS accepts an invitation only for its email.
pub(crate) async fn invitation_accepted(
    invitation: Invitation,
    email: &str,
    workos_id: String,
    user_id: serde_json::Value,
) -> laravel::Result<()> {
    if !invitation.email.trim().eq_ignore_ascii_case(email.trim()) {
        return Ok(());
    }
    laravel::event::dispatch(InvitationAccepted {
        invitation_id: invitation.id,
        organization_id: invitation.organization_id,
        workos_id,
        user_id,
    })
    .await
}
