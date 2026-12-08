use laravel::http::{Request, Response};

use crate::signin::Step;

/// The validated body of `POST {prefix}/organization`.
#[derive(Debug, serde::Deserialize, laravel::validation::Validate)]
struct SelectOrganization {
    organization_id: Option<String>,
}

checked_input!(SelectOrganization { "organization_id" => [Required] });

/// `POST {prefix}/organization {organization_id}`: finishes a sign-in that WorkOS paused with
/// `organization_selection_required` (step `organization`), for a user who belongs to several
/// organizations ([`signin::select_organization`](crate::signin::select_organization)).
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
    let asks = super::Asks::of(&request);
    let result =
        crate::signin::select_organization(request, super::given(input.organization_id)).await;
    super::answer(asks, &session, result, super::Restart::from(&state)).await
}
