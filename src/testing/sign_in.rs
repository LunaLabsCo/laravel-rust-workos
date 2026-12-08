use std::future::{Future, IntoFuture};
use std::pin::Pin;

use laravel::Application;
use laravel::testing::{MakesHttpRequests, TestResponse};

use crate::config::WorkosConfig;

/// Signs in through our real login and callback routes, as WorkOS user `workos_id` of a
/// [`FakeWorkos`](super::FakeWorkos) (the fake treats the authorization code as the user ID).
///
/// It sends `GET {prefix}/login`, reads the `state` from the AuthKit redirect, and comes back to
/// `GET {prefix}/callback?code={workos_id}&state=…` with the login's cookies. Awaiting it returns
/// the callback's response; pass it to `.with_cookies_from(&response)` to stay signed in.
///
/// ```ignore
/// use laravel_workos::testing::sign_in;
///
/// let signed_in = sign_in(&app, "user_01").await;
/// signed_in.assert_redirect();
/// app.get("/dashboard").with_cookies_from(&signed_in).await.assert_ok();
/// ```
///
/// Use [`from`](SignIn::from) to start from an earlier response, such as the redirect of a guest
/// sent to the login page (the callback then returns to the page the guest wanted).
pub fn sign_in<'a>(app: &'a Application, workos_id: impl Into<String>) -> SignIn<'a> {
    SignIn {
        app,
        workos_id: workos_id.into(),
        from: None,
        headers: Vec::new(),
    }
}

/// A sign-in in progress; see [`sign_in`]. Await it for the callback's response.
#[must_use = "await the sign-in to run it"]
pub struct SignIn<'a> {
    app: &'a Application,
    workos_id: String,
    from: Option<&'a TestResponse>,
    headers: Vec<(String, String)>,
}

impl std::fmt::Debug for SignIn<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SignIn")
            .field("workos_id", &self.workos_id)
            .finish_non_exhaustive()
    }
}

impl<'a> SignIn<'a> {
    /// Starts the login with the cookies of `previous` (its session, and so its previous URL).
    pub fn from(mut self, previous: &'a TestResponse) -> Self {
        self.from = Some(previous);
        self
    }

    /// Sends `name: value` with both requests (such as `user-agent`, which WorkOS Radar receives).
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
        assert!(
            config.routes.enabled,
            "`testing::sign_in` uses our login and callback routes, and WORKOS_ROUTES is false"
        );
        let prefix = config.routes.prefix.trim_end_matches('/');

        let mut login = self.app.get(format!("{prefix}/login"));
        for (name, value) in &self.headers {
            login = login.header(name, value);
        }
        if let Some(previous) = self.from {
            login = login.with_cookies_from(previous);
        }
        let login = login.await;
        let location = login.header("location").unwrap_or_else(|| {
            panic!(
                "`testing::sign_in`: {prefix}/login answered {} without a redirect to AuthKit",
                login.status()
            )
        });
        let state = state_of(location);

        let mut callback = self
            .app
            .get(format!(
                "{prefix}/callback?code={}&state={}",
                encode(&self.workos_id),
                encode(&state)
            ))
            .with_cookies_from(&login);
        for (name, value) in &self.headers {
            callback = callback.header(name, value);
        }
        callback.await
    }
}

impl<'a> IntoFuture for SignIn<'a> {
    type Output = TestResponse;
    type IntoFuture = Pin<Box<dyn Future<Output = TestResponse> + 'a>>;

    fn into_future(self) -> Self::IntoFuture {
        Box::pin(self.run())
    }
}

/// The `state` parameter of the AuthKit authorization URL.
fn state_of(location: &str) -> String {
    let url = url::Url::parse(location)
        .unwrap_or_else(|error| panic!("the login redirect {location:?} isn't a URL: {error}"));
    url.query_pairs()
        .find(|(key, _)| key == "state")
        .map(|(_, value)| value.into_owned())
        .unwrap_or_else(|| panic!("the login redirect {location:?} has no `state`"))
}

fn encode(value: &str) -> String {
    url::form_urlencoded::byte_serialize(value.as_bytes()).collect()
}
