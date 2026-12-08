//! [`register`]: sign-up with an email and password (§5.2 of `docs/design/custom-signin.md`),
//! with or without a WorkOS invitation, or vouched for by the app.

use std::future::{Future, IntoFuture};
use std::pin::Pin;

use laravel::http::Request;
use workos::resources::user_management::{
    AuthenticateWithPasswordParams, CreateUserParams, CreateUserParamsBody, ListUsersParams,
    Password, UpdateUserParams, UpdateUserParamsBody,
};
use workos::{SecretString, User};

use super::error::{Action, SignInError, classify};
use super::invitation::{self, Invited};
use super::outcome::{self, Outcome};
use crate::client::Workos;

/// Signs a new user up with an email and password, then signs them in, from the app's own
/// handler. `POST {prefix}/register` is built on it.
///
/// WorkOS has no sign-up call: this creates the user (`create_user`), then runs the password
/// grant. Email verification is always on at WorkOS, so the usual answer is
/// [`Outcome::Pending`] on step `verify-email`; once the code is in, the user is signed in like
/// the AuthKit callback signs them in (store sync, `UserRegistered`, `SignedIn`).
///
/// - **With an invitation** ([`invitation_token`](Registration::invitation_token)): WorkOS
///   created the invited user when it sent the invitation, so the call checks the invitation
///   (pending, and for this email) and only then sets that user's password and names
///   (`update_user`), then signs in with the token. The invitation is accepted at that grant
///   (and WorkOS skips email verification within 10 minutes of sending it), and
///   [`InvitationAccepted`](super::InvitationAccepted) follows `SignedIn`. An invited email that
///   already has a verified account is [`SignInError::EmailTaken`]: sign in with the invitation
///   instead ([`password`](super::password) takes the token too).
/// - **Vouched for by the app** ([`email_verified`](Registration::email_verified)): the user is
///   created with a verified email, so no verify step follows. For an app that proved the
///   address itself, such as through a signed invite link. Never from a visitor's input: the
///   route can't set it.
///
/// It forgets any pending sign-in first. **Throttling is the caller's job**; the route allows 5
/// a minute per IP.
///
/// # Errors
///
/// - [`SignInError::EmailTaken`] (field `email`, `validation.unique`): the email has an account.
///   Sign-up tells, as Breeze's `unique` rule does: WorkOS can't email "you already have an
///   account".
/// - [`SignInError::WeakPassword`] (field `password`): one message per WorkOS rule that failed.
/// - [`SignInError::InvalidEmail`] (field `email`): WorkOS refused the address.
/// - [`SignInError::InvalidInvitation`], [`SignInError::InvitationEmailMismatch`] (field `email`).
/// - [`SignInError::Refused`]: the app's store refused the new user.
///
/// ```ignore
/// use laravel_workos::signin::{self, Outcome};
///
/// // An invite-only app's accept page: its signed link proved the address.
/// let outcome = signin::register(request, &invite.email, &input.password)
///     .first_name(&input.first_name)
///     .email_verified()
///     .return_to(invite_page.clone()) // the page then claims the invite, signed in
///     .await?;
/// match outcome {
///     Outcome::SignedIn(_) => Ok(Redirect::to(invite_page).into_response()),
///     other => Ok(other.into_response()), // a step the dashboard requires (MFA, …)
/// }
/// ```
pub fn register(
    request: Request,
    email: impl Into<String>,
    password: impl AsRef<str>,
) -> Registration {
    Registration {
        request,
        email: email.into(),
        password: SecretString::from(password.as_ref().to_owned()),
        first_name: None,
        last_name: None,
        invitation_token: None,
        email_verified: false,
        signals_id: None,
        return_to: None,
    }
}

/// A sign-up in progress; see [`register`]. Await it for the [`Outcome`].
#[must_use = "await the sign-up to run it"]
pub struct Registration {
    request: Request,
    email: String,
    password: SecretString,
    first_name: Option<String>,
    last_name: Option<String>,
    invitation_token: Option<SecretString>,
    email_verified: bool,
    signals_id: Option<String>,
    return_to: Option<String>,
}

impl std::fmt::Debug for Registration {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Registration")
            .field("email", &self.email)
            .field("first_name", &self.first_name)
            .field("last_name", &self.last_name)
            .field("email_verified", &self.email_verified)
            .field("return_to", &self.return_to)
            .finish_non_exhaustive()
    }
}

/// `Some` for a name with something in it.
fn name(value: impl Into<String>) -> Option<String> {
    let value = value.into();
    let value = value.trim();
    (!value.is_empty()).then(|| value.to_owned())
}

impl Registration {
    /// The user's first name. A blank one is left out.
    pub fn first_name(mut self, first_name: impl Into<String>) -> Self {
        self.first_name = name(first_name);
        self
    }

    /// The user's last name. A blank one is left out.
    pub fn last_name(mut self, last_name: impl Into<String>) -> Self {
        self.last_name = name(last_name);
        self
    }

    /// A WorkOS invitation to accept: sign-up for the invited email (see [`register`]).
    pub fn invitation_token(mut self, token: impl Into<String>) -> Self {
        self.invitation_token = Some(SecretString::from(token.into()));
        self
    }

    /// The app vouches for the address (a signed invite link proved it): the user is created with
    /// a verified email and no verify step follows. Library only; never from a visitor's input.
    pub fn email_verified(mut self) -> Self {
        self.email_verified = true;
        self
    }

    /// The `signals_id` from Radar's browser package (`@workos-inc/radar`). It goes with
    /// `create_user`, whose Radar attempt the grant then carries, as WorkOS's sign-up example
    /// does; an invitation sign-up, which creates no user, sends it with the grant. A blank one is
    /// left out.
    pub fn signals_id(mut self, signals_id: impl Into<String>) -> Self {
        self.signals_id = Some(signals_id.into()).filter(|id| !id.trim().is_empty());
        self
    }

    /// Where the user lands once signed in, now or after a pending step finishes on the crate's
    /// route, instead of the intended URL. A path, or a URL on this app's origin; another origin
    /// is a server error, never a redirect.
    pub fn return_to(mut self, url: impl Into<String>) -> Self {
        self.return_to = Some(url.into());
        self
    }

    async fn run(self) -> Result<Outcome, SignInError> {
        let session = outcome::session_of(&self.request)?;
        let return_to = outcome::check_return_to(&self.request, self.return_to.clone())?;
        super::pending::forget(&session);

        let email = self.email.trim().to_lowercase();
        let workos = laravel::resolve::<Workos>()
            .await
            .map_err(SignInError::Framework)?;
        let invited = match &self.invitation_token {
            Some(token) => Some(Invited {
                invitation: invitation::check(&workos, token.expose(), &email).await?,
                token: token.clone(),
            }),
            None => None,
        };
        let radar_auth_attempt_id = match &invited {
            // Nothing below runs unless the invitation checked out for this email.
            Some(_) => match invited_user(&workos, &email).await? {
                Some(user) => {
                    self.set_password(&workos, &user.id).await?;
                    None
                }
                // The invited user is gone (deleted since): create one, unverified.
                None => self.create(&workos, &email).await?,
            },
            None => self.create(&workos, &email).await?,
        };

        let Self {
            request,
            password,
            signals_id,
            ..
        } = self;
        let mut params = AuthenticateWithPasswordParams::new(email.clone(), password);
        params.invitation_token = invited.as_ref().map(|i| i.token.clone());
        // Radar's attempt from `create_user` already carries the browser's signals.
        if radar_auth_attempt_id.is_none() {
            params.signals_id = signals_id;
        }
        params.radar_auth_attempt_id = radar_auth_attempt_id;
        params.ip_address = Some(request.ip().to_string());
        params.user_agent = request.header("user-agent").map(str::to_owned);
        let answer = workos
            .client()
            .user_management()
            .authenticate_with_password(params)
            .await;
        match answer {
            Ok(response) => outcome::finish_with(
                request,
                &session,
                response,
                return_to,
                invited.map(|i| i.invitation),
            )
            .await
            .map(Outcome::SignedIn),
            Err(error) => {
                let continuation = classify(error, Action::SignIn)?;
                invitation::pend(&request, &session, continuation, &email, return_to, invited)
                    .await
                    .map(Outcome::Pending)
            }
        }
    }

    /// `create_user` with the password, names and Radar's fields; returns Radar's attempt ID for
    /// the grant.
    async fn create(&self, workos: &Workos, email: &str) -> Result<Option<String>, SignInError> {
        let mut body = CreateUserParamsBody::new(email);
        body.first_name.clone_from(&self.first_name);
        body.last_name.clone_from(&self.last_name);
        body.email_verified = self.email_verified.then_some(true);
        body.ip_address = Some(self.request.ip().to_string());
        body.user_agent = self.request.header("user-agent").map(str::to_owned);
        body.signals_id.clone_from(&self.signals_id);
        body.password = Some(Password::Plaintext {
            password: self.password.expose().to_owned(),
        });
        let created = workos
            .client()
            .user_management()
            .create_user(CreateUserParams::new(body))
            .await
            .map_err(|error| SignInError::from_workos(error, Action::Register))?;
        Ok(created.radar_auth_attempt_id)
    }

    /// Sets the invited user's password and names (`update_user`). Only after
    /// [`invitation::check`] passed for this email: the token is what proves the address.
    async fn set_password(&self, workos: &Workos, user_id: &str) -> Result<(), SignInError> {
        let mut body = UpdateUserParamsBody::new();
        body.first_name.clone_from(&self.first_name);
        body.last_name.clone_from(&self.last_name);
        body.email_verified = self.email_verified.then_some(true);
        body.password = Some(Password::Plaintext {
            password: self.password.expose().to_owned(),
        });
        workos
            .client()
            .user_management()
            .update_user(user_id, UpdateUserParams::new(body))
            .await
            .map_err(|error| SignInError::from_workos(error, Action::Register))?;
        Ok(())
    }
}

/// The user WorkOS created for an invitation to `email`, if it is still that placeholder (not
/// verified). A verified one is an account someone uses: [`SignInError::EmailTaken`], so a
/// sign-up form never replaces its password.
async fn invited_user(workos: &Workos, email: &str) -> Result<Option<User>, SignInError> {
    let params = ListUsersParams {
        email: Some(email.to_owned()),
        ..ListUsersParams::default()
    };
    let users = workos
        .client()
        .user_management()
        .list_users(params)
        .await
        .map_err(|error| SignInError::from_workos(error, Action::Send))?;
    match users
        .data
        .into_iter()
        .find(|user| user.email.eq_ignore_ascii_case(email))
    {
        Some(user) if user.email_verified => Err(SignInError::EmailTaken),
        other => Ok(other),
    }
}

impl IntoFuture for Registration {
    type Output = Result<Outcome, SignInError>;
    type IntoFuture = Pin<Box<dyn Future<Output = Self::Output> + Send>>;

    fn into_future(self) -> Self::IntoFuture {
        Box::pin(self.run())
    }
}
