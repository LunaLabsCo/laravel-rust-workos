//! WorkOS invitations, accepted at sign-in and sign-up (§5.8 of `docs/design/custom-signin.md`).
//!
//! The crate doesn't send invitations (an admin action in the app). It checks the
//! `invitation_token` a visitor brings with [`invitation`] (pending, and for the email they typed)
//! before any call that uses it, and dispatches
//! [`InvitationAccepted`](super::InvitationAccepted) once the sign-in that carried it finishes.

use serde::{Deserialize, Serialize};
use workos::enums::UserInviteState;

use super::error::{Action, SignInError};
use crate::client::Workos;

/// A pending WorkOS invitation, from [`invitation`]: what the app's invite page shows (the email to
/// prefill, the organization).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct Invitation {
    /// The invitation's ID (`invitation_…`).
    pub id: String,
    /// The invited email.
    pub email: String,
    /// The organization the invitation adds the user to, if any.
    pub organization_id: Option<String>,
    /// The role the membership gets, if the invitation names one.
    pub role_slug: Option<String>,
    /// When the invitation expires (RFC 3339).
    pub expires_at: String,
}

/// The pending invitation behind `token` (`find_invitation_by_token`), for the app's invite page,
/// such as one the dashboard's "user invitation URL" opens with `?invitation_token=`.
///
/// # Errors
///
/// - [`SignInError::InvalidInvitation`] for an unknown token, or an invitation that is no longer
///   pending (accepted, expired or revoked).
/// - [`SignInError::Server`] when WorkOS fails, [`SignInError::Framework`] when the client can't
///   be resolved.
pub async fn invitation(token: &str) -> Result<Invitation, SignInError> {
    let workos = laravel::resolve::<Workos>()
        .await
        .map_err(SignInError::Framework)?;
    find(&workos, token).await
}

/// The pending invitation behind `token`.
pub(crate) async fn find(workos: &Workos, token: &str) -> Result<Invitation, SignInError> {
    if token.is_empty() {
        return Err(SignInError::InvalidInvitation);
    }
    let invite = match workos
        .client()
        .user_management()
        .find_invitation_by_token(token)
        .await
    {
        Ok(invite) => invite,
        Err(workos::Error::Api(api)) if api.status == 404 => {
            return Err(SignInError::InvalidInvitation);
        }
        Err(error) => return Err(SignInError::from_workos(error, Action::Send)),
    };
    if invite.state != UserInviteState::Pending {
        return Err(SignInError::InvalidInvitation);
    }
    Ok(Invitation {
        id: invite.id,
        email: invite.email,
        organization_id: invite.organization_id,
        role_slug: invite.role_slug,
        expires_at: invite.expires_at,
    })
}

/// The pending invitation behind `token`, for `email` (compared without case or surrounding
/// spaces). Nothing that uses the token runs before this passes.
pub(crate) async fn check(
    workos: &Workos,
    token: &str,
    email: &str,
) -> Result<Invitation, SignInError> {
    let invitation = find(workos, token).await?;
    if !invitation.email.trim().eq_ignore_ascii_case(email.trim()) {
        return Err(SignInError::InvitationEmailMismatch);
    }
    Ok(invitation)
}

/// A checked invitation and its token, as a first call carries them into the grant and, through a
/// continuation, into the pending sign-in.
pub(crate) struct Invited {
    pub(crate) token: workos::SecretString,
    pub(crate) invitation: Invitation,
}

/// [`outcome::pend`](super::outcome::pend) for a first call: stores the pending sign-in for
/// `continuation`, keeping the invitation (if any) for the step that finishes it.
pub(crate) async fn pend(
    request: &laravel::http::Request,
    session: &laravel::session::Session,
    continuation: super::Continuation,
    email: &str,
    return_to: Option<String>,
    invited: Option<Invited>,
) -> Result<super::Next, SignInError> {
    let mut state = super::PendingState::from_continuation(continuation, email, super::now());
    state.return_to = return_to;
    if let Some(Invited { token, invitation }) = invited {
        state.invitation_token = Some(token);
        state.invitation = Some(invitation);
    }
    super::store(session, &state);
    super::next(request, state, None).await
}
