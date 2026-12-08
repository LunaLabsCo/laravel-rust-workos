use laravel::http::{Request, Response};
use workos::resources::user_management::AuthenticateWithOrganizationSelectionParams;

use crate::client::Workos;
use crate::signin::{Action, SignInError, Step, classify};

/// The validated body of `POST {prefix}/organization`.
#[derive(Debug, serde::Deserialize, laravel::validation::Validate)]
#[validate(anyone)]
struct SelectOrganization {
    #[validate(required)]
    organization_id: String,
}

/// `POST {prefix}/organization {organization_id}`: finishes a sign-in that WorkOS paused with
/// `organization_selection_required` (step `organization`), for a user who belongs to several
/// organizations.
///
/// - The ID must be one the pending sign-in offered (`organization_id`: "The selected
///   organization is invalid."); WorkOS isn't asked otherwise.
/// - Success signs the user in to that organization ([`Member::organization`](crate::Member))
///   and redirects to where the sign-in started, else the intended URL, else `WORKOS_HOME`.
/// - The organization's policies may ask for another step (TOTP), for SSO (a redirect through
///   its connection), or for another sign-in method (back to the login page with the allowed
///   methods in [`props`](crate::signin::props)).
/// - Nothing pending, or it expired: back to the login page with "Your sign-in expired".
///
/// It answers Inertia, plain forms and JSON as every sign-in route does (see
/// [`signin`](crate::signin)). Guests only (`RedirectIfAuthenticated`).
pub async fn select_organization(request: Request) -> laravel::Result<Response> {
    let session = super::session_of(&request)?;
    let state = match super::pending_on(&request, &session, Step::Organization) {
        Ok(state) => state,
        Err(answer) => return answer,
    };
    let input: SelectOrganization = request.validate().await?;
    if !state
        .organizations
        .iter()
        .any(|organization| organization.id == input.organization_id)
    {
        return Err(SignInError::InvalidOrganization.into());
    }
    let Some(token) = state.token.clone() else {
        return super::start_again(&request, &session, SignInError::PendingExpired);
    };

    let mut params = AuthenticateWithOrganizationSelectionParams::new(token, input.organization_id);
    (params.ip_address, params.user_agent) = super::client(&request);
    let workos = laravel::resolve::<Workos>().await?;
    let result = workos
        .client()
        .user_management()
        .authenticate_with_organization_selection(params)
        .await;
    match result {
        Ok(response) => super::signed_in(request, &session, response).await,
        Err(error) => match classify(error, Action::Organization) {
            Ok(continuation) => {
                let email = state.email.clone();
                super::next_step(&request, &session, Some(&state), continuation, &email).await
            }
            Err(error) => super::code_failed(&request, &session, state, error).await,
        },
    }
}
