//! The demo app (U9 fills it in): AuthKit login, a policy over `Member<WorkosUser>`, logout.
//! It compiles against the crate's public API, so signature changes break CI here first.

use laravel::Application;
use laravel::auth::{Authenticate, Authenticated};
use laravel::foundation::ApplicationBuilder;
use laravel_workos::prelude::*;
use laravel_workos::store::MemoryStore;
use laravel_workos::{Member, WorkosUser};

/// The app, before `create()`, so tests can swap in a fake WorkOS.
pub fn builder() -> ApplicationBuilder {
    Application::configure()
        .with_workos::<MemoryStore>()
        .with_routing(|routing, _config| {
            routing.web(|r| {
                r.get("/", home);
                r.get("/dashboard", dashboard).middleware(Authenticate);
            });
        })
}

/// The app.
pub fn app() -> Application {
    builder().create()
}

async fn home(member: Option<Member<WorkosUser>>) -> String {
    match member {
        Some(member) => format!("hello {} ({:?})", member.email, member.organization()),
        None => "hello guest".to_owned(),
    }
}

async fn dashboard(Authenticated(user): Authenticated<WorkosUser>) -> String {
    format!("dashboard for {}", user.email)
}

fn main() {
    // U9: `app().run()` (the session middleware is in since U7).
    let _ = app;
}

#[cfg(test)]
mod tests {
    use laravel::Application;
    use laravel::config::Env;
    use laravel::testing::MakesHttpRequests;
    use laravel_workos::testing::{FakeWorkos, TestWorkos, profile};

    fn create() -> Application {
        let mut env = Env::default();
        env.set(
            [
                (
                    "APP_KEY",
                    "base64:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
                ),
                ("WORKOS_CLIENT_ID", "client_demo"),
                ("WORKOS_API_KEY", "sk_test_demo"),
                ("WORKOS_REDIRECT_URL", "http://localhost/workos/callback"),
            ]
            .into_iter()
            .map(|(key, value)| (key.to_owned(), value.to_owned()))
            .collect(),
        );
        let fake = FakeWorkos::new("client_demo").user(profile("user_01", "taylor@example.com"));
        TestWorkos::install(super::builder().replace_env(env), &fake).create()
    }

    /// The `state` query parameter of an AuthKit URL (base64url, so never percent-encoded).
    fn state_of(location: &str) -> &str {
        location
            .split(['?', '&'])
            .find_map(|pair| pair.strip_prefix("state="))
            .expect("a state parameter")
    }

    #[laravel::test(app = create)]
    async fn login_dashboard_logout(app: Application) {
        app.get("/").await.assert_see("hello guest");

        let guest = app.get("/dashboard").await;
        guest.assert_redirect_to("/workos/login");

        let login = app.get("/workos/login").with_cookies_from(&guest).await;
        let location = login.header("location").expect("a redirect to AuthKit");
        assert!(location.starts_with("https://api.workos.com/user_management/authorize"));

        let callback = app
            .get(format!(
                "/workos/callback?code=user_01&state={}",
                state_of(location)
            ))
            .with_cookies_from(&login)
            .await;
        callback.assert_authenticated();
        let back = callback.header("location").expect("a redirect back");
        assert!(back.ends_with("/dashboard"), "{back}");

        app.get("/dashboard")
            .with_cookies_from(&callback)
            .await
            .assert_see("dashboard for taylor@example.com");

        // The session middleware verified the stored token and inserted the member.
        app.get("/")
            .with_cookies_from(&callback)
            .await
            .assert_see("hello taylor@example.com (None)");

        let logout = app
            .post("/workos/logout")
            .with_cookies_from(&callback)
            .await;
        logout.assert_guest();
        let to = logout.header("location").expect("a redirect to WorkOS");
        assert!(
            to.starts_with("https://api.workos.com/user_management/sessions/logout?session_id="),
            "{to}"
        );
    }
}
