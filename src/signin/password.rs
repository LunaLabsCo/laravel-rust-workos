//! [`password`]: sign in with an email and password (§5.1 of `docs/design/custom-signin.md`).

use std::future::{Future, IntoFuture};
use std::pin::Pin;

use laravel::http::Request;
use workos::SecretString;
use workos::resources::user_management::AuthenticateWithPasswordParams;

use super::error::{Action, SignInError, classify};
use super::invitation::{self, Invited};
use super::outcome::{self, Outcome};
use crate::client::Workos;

/// Signs in with an email and password through WorkOS's password grant, from the app's own
/// handler. `POST {prefix}/login` is built on it.
///
/// It forgets any pending sign-in (a new attempt), then:
/// - on success, signs the user in like the AuthKit callback (store sync, `UserRegistered` for a
///   new user, the guard login, the tokens, `SignedIn`): [`Outcome::SignedIn`];
/// - when WorkOS wants another step first (verify the email, a TOTP code, …), stores the pending
///   sign-in: [`Outcome::Pending`];
/// - otherwise, a [`SignInError`]. A wrong password and an unknown email are the same
///   [`SignInError::InvalidCredentials`].
///
/// It takes the request by value: the login needs the request's parts (UPSTREAM FW-2).
///
/// **Throttling is the caller's job**, as with Laravel's `Auth::attempt`. `POST {prefix}/login`
/// counts failed attempts per email and IP, five a minute (Breeze).
///
/// ```ignore
/// use laravel_workos::signin::{self, Outcome};
///
/// let outcome = signin::password(request, &input.email, &input.password)
///     .return_to(invite_page.clone())  // where a later step lands too
///     .await?;
/// match outcome {
///     Outcome::SignedIn(_) => Ok(Redirect::to(invite_page).into_response()),
///     other => Ok(other.into_response()),
/// }
/// ```
pub fn password(
    request: Request,
    email: impl Into<String>,
    password: impl AsRef<str>,
) -> PasswordSignIn {
    PasswordSignIn {
        request,
        email: email.into(),
        password: SecretString::from(password.as_ref().to_owned()),
        invitation_token: None,
        signals_id: None,
        return_to: None,
    }
}

/// A password sign-in in progress; see [`password`]. Await it for the [`Outcome`].
#[must_use = "await the sign-in to run it"]
pub struct PasswordSignIn {
    request: Request,
    email: String,
    password: SecretString,
    invitation_token: Option<SecretString>,
    signals_id: Option<String>,
    return_to: Option<String>,
}

impl std::fmt::Debug for PasswordSignIn {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PasswordSignIn")
            .field("email", &self.email)
            .field("return_to", &self.return_to)
            .finish_non_exhaustive()
    }
}

impl PasswordSignIn {
    /// A WorkOS invitation to accept at this sign-in, such as an existing user's invitation to an
    /// organization. It is checked first (pending, and for this email); the membership and its
    /// role then reach [`Member`](crate::Member) through the token's claims, and
    /// [`InvitationAccepted`](super::InvitationAccepted) follows `SignedIn`.
    pub fn invitation_token(mut self, token: impl Into<String>) -> Self {
        self.invitation_token = Some(SecretString::from(token.into()));
        self
    }

    /// The `signals_id` from Radar's browser package (`@workos-inc/radar`), sent with the grant so
    /// Radar ties the browser's signals to this attempt. A blank one is left out.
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
        let Self {
            request,
            email,
            password,
            invitation_token,
            signals_id,
            return_to,
        } = self;
        let session = outcome::session_of(&request)?;
        let return_to = outcome::check_return_to(&request, return_to)?;
        super::pending::forget(&session);

        let email = email.trim().to_lowercase();
        let workos = laravel::resolve::<Workos>()
            .await
            .map_err(SignInError::Framework)?;
        let invited = match invitation_token {
            Some(token) => Some(Invited {
                invitation: invitation::check(&workos, token.expose(), &email).await?,
                token,
            }),
            None => None,
        };
        let mut params = AuthenticateWithPasswordParams::new(email.clone(), password);
        params.invitation_token = invited.as_ref().map(|i| i.token.clone());
        params.signals_id = signals_id;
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
}

impl IntoFuture for PasswordSignIn {
    type Output = Result<Outcome, SignInError>;
    type IntoFuture = Pin<Box<dyn Future<Output = Self::Output> + Send>>;

    fn into_future(self) -> Self::IntoFuture {
        Box::pin(self.run())
    }
}
