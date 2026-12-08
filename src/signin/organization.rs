//! [`select_organization`]: finish a sign-in that waits for the user to pick an organization (§5.5
//! of `docs/design/custom-signin.md`).

use std::future::{Future, IntoFuture};
use std::pin::Pin;

use laravel::http::Request;
use workos::resources::user_management::AuthenticateWithOrganizationSelectionParams;

use super::continuation::Step;
use super::error::{Action, SignInError};
use super::outcome::{self, Outcome};
use super::pending;
use crate::client::Workos;

/// Answers an `organization` pending sign-in (WorkOS's `organization_selection_required`, for a
/// user in several organizations) with the one the user picked
/// (`authenticate_with_organization_selection`), from the app's own handler.
/// `POST {prefix}/organization` is built on it.
///
/// - An organization the pending sign-in offered: signed in to it ([`Outcome::SignedIn`], to the
///   `return_to` of the call that started the sign-in, else the intended URL), or the next step
///   its policies ask for ([`Outcome::Pending`]: TOTP).
/// - Any other ID: [`SignInError::InvalidOrganization`], without asking WorkOS.
/// - Nothing pending on this step, or WorkOS no longer knows it: [`SignInError::PendingExpired`].
/// - The organization wants SSO or another method: [`SignInError::SsoRequired`] or
///   [`SignInError::AuthMethodsRequired`]; the route follows them.
pub fn select_organization(
    request: Request,
    organization_id: impl Into<String>,
) -> OrganizationSelection {
    OrganizationSelection {
        request,
        organization_id: organization_id.into(),
    }
}

/// An organization selection in progress; see [`select_organization`]. Await it for the
/// [`Outcome`].
#[must_use = "await the sign-in to run it"]
pub struct OrganizationSelection {
    request: Request,
    organization_id: String,
}

impl std::fmt::Debug for OrganizationSelection {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OrganizationSelection")
            .field("organization_id", &self.organization_id)
            .finish_non_exhaustive()
    }
}

impl OrganizationSelection {
    async fn run(self) -> Result<Outcome, SignInError> {
        let Self {
            request,
            organization_id,
        } = self;
        let session = outcome::session_of(&request)?;
        let state = pending::load(&session)
            .filter(|state| state.step == Step::Organization)
            .ok_or(SignInError::PendingExpired)?;
        if !state
            .organizations
            .iter()
            .any(|organization| organization.id == organization_id)
        {
            return Err(SignInError::InvalidOrganization);
        }
        let Some(token) = state.token.clone() else {
            pending::forget(&session);
            return Err(SignInError::PendingExpired);
        };
        let mut params = AuthenticateWithOrganizationSelectionParams::new(token, organization_id);
        params.ip_address = Some(request.ip().to_string());
        params.user_agent = request.header("user-agent").map(str::to_owned);
        let workos = laravel::resolve::<Workos>().await?;
        let result = workos
            .client()
            .user_management()
            .authenticate_with_organization_selection(params)
            .await;
        super::codes::answer(request, &session, state, result, Action::Organization).await
    }
}

impl IntoFuture for OrganizationSelection {
    type Output = Result<Outcome, SignInError>;
    type IntoFuture = Pin<Box<dyn Future<Output = Self::Output> + Send>>;

    fn into_future(self) -> Self::IntoFuture {
        Box::pin(self.run())
    }
}
