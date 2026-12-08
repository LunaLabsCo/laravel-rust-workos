use std::future::{Future, IntoFuture};
use std::pin::Pin;

use laravel::Application;
use laravel::testing::{MakesHttpRequests, TestResponse};

use crate::config::WorkosConfig;

/// Signs in through our real `POST {prefix}/login` route with an email and password (`signin`
/// feature), as a browser form would: a same-origin form post, so CSRF passes.
///
/// Give the [`FakeWorkos`](super::FakeWorkos) the user with
/// [`user_with_password`](super::FakeWorkos::user_with_password). Awaiting it returns the route's
/// response; pass it to `.with_cookies_from(&response)` to stay signed in.
///
/// ```ignore
/// use laravel_workos::testing::{FakeWorkos, profile, sign_in_with_password};
///
/// let fake = FakeWorkos::new("client_test")
///     .user_with_password(profile("user_01", "ada@example.net"), "secret");
/// // … build the app with `TestWorkos::install(builder, &fake)` …
/// let signed_in = sign_in_with_password(&app, "ada@example.net", "secret").await;
/// signed_in.assert_redirect_to("/dashboard");
/// app.get("/dashboard").with_cookies_from(&signed_in).await.assert_ok();
/// ```
///
/// Use [`from`](PasswordLogin::from) to post with an earlier response's cookies, such as the
/// redirect of a guest sent to the login page (the sign-in then lands on the page the guest
/// wanted).
pub fn sign_in_with_password<'a>(
    app: &'a Application,
    email: impl Into<String>,
    password: impl Into<String>,
) -> PasswordLogin<'a> {
    PasswordLogin {
        app,
        email: email.into(),
        password: password.into(),
        from: None,
        headers: Vec::new(),
    }
}

/// A password sign-in in progress; see [`sign_in_with_password`]. Await it for the response.
#[must_use = "await the sign-in to run it"]
pub struct PasswordLogin<'a> {
    app: &'a Application,
    email: String,
    password: String,
    from: Option<&'a TestResponse>,
    headers: Vec<(String, String)>,
}

impl std::fmt::Debug for PasswordLogin<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PasswordLogin")
            .field("email", &self.email)
            .finish_non_exhaustive()
    }
}

impl<'a> PasswordLogin<'a> {
    /// Posts with the cookies of `previous` (its session, and so its intended URL).
    pub fn from(mut self, previous: &'a TestResponse) -> Self {
        self.from = Some(previous);
        self
    }

    /// Sends `name: value` too, such as `x-inertia: true` or `user-agent`.
    pub fn header(mut self, name: impl Into<String>, value: impl Into<String>) -> Self {
        self.headers.push((name.into(), value.into()));
        self
    }

    async fn run(self) -> TestResponse {
        let config = self
            .app
            .config()
            .get::<WorkosConfig>()
            .cloned()
            .unwrap_or_default();
        let prefix = config.signin_prefix().trim_end_matches('/').to_owned();
        let mut request = self
            .app
            .post(format!("{prefix}/login"))
            .header("sec-fetch-site", "same-origin")
            .form([("email", &self.email), ("password", &self.password)]);
        for (name, value) in &self.headers {
            request = request.header(name, value);
        }
        if let Some(previous) = self.from {
            request = request.with_cookies_from(previous);
        }
        request.await
    }
}

impl<'a> IntoFuture for PasswordLogin<'a> {
    type Output = TestResponse;
    type IntoFuture = Pin<Box<dyn Future<Output = TestResponse> + 'a>>;

    fn into_future(self) -> Self::IntoFuture {
        Box::pin(self.run())
    }
}
