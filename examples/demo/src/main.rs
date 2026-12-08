//! The demo app: AuthKit login, a policy over `Member<WorkosUser>`, logout.
//!
//! It compiles against the crate's public API, so signature changes break CI here first, and its
//! test runs the whole flow against the in-process `FakeWorkos`.
//!
//! To try it against a real WorkOS environment, set `APP_KEY`, `WORKOS_CLIENT_ID`,
//! `WORKOS_API_KEY` and `WORKOS_REDIRECT_URL` (`http://localhost:8000/workos/callback`, also
//! registered in the WorkOS dashboard), then `cargo run -p demo`. Users live in memory
//! (`MemoryStore`), so a restart forgets them; a real app picks `WorkosApiStore` or `DbStore`.

use std::process::ExitCode;

use laravel::Application;
use laravel::auth::{Authenticate, Authenticated, policy};
use laravel::foundation::ApplicationBuilder;
use laravel::http::Request;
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
                r.get("/orgs/{org}/projects", projects)
                    .middleware(Authenticate);
            });
        })
}

/// The app.
pub fn app() -> Application {
    builder().create()
}

/// Public: a guest gets `None`, a signed-in user their member.
async fn home(member: Option<Member<WorkosUser>>) -> String {
    match member {
        Some(member) => format!("hello {} ({:?})", member.email, member.organization()),
        None => "hello guest".to_owned(),
    }
}

/// Behind `Authenticate`: the session guard's user, as in any Laravel Rust app.
async fn dashboard(Authenticated(user): Authenticated<WorkosUser>) -> String {
    format!("dashboard for {}", user.email)
}

/// An organization's projects page.
struct Organization {
    id: String,
}

struct OrganizationPolicy;

/// Policies see the user plus the verified WorkOS claims of the session.
#[policy]
impl OrganizationPolicy {
    /// Admins may do anything.
    fn before(member: &Member<WorkosUser>) -> Option<bool> {
        member.has_role("admin").then_some(true)
    }

    /// Members of the organization with the `projects:read` permission.
    pub fn view_projects(member: &Member<WorkosUser>, org: &Organization) -> bool {
        member.in_org(&org.id) && member.can_do("projects:read")
    }
}

/// `GET /orgs/{org}/projects`: `403` unless the policy allows it.
async fn projects(request: Request) -> laravel::Result<String> {
    let org = Organization {
        id: request
            .uri()
            .path()
            .split('/')
            .nth(2)
            .unwrap_or_default()
            .to_owned(),
    };
    request
        .authorize::<Member<WorkosUser>, _, _>(OrganizationPolicy::view_projects, &org)
        .await?;
    Ok(format!("projects of {}", org.id))
}

fn main() -> ExitCode {
    builder().run()
}

#[cfg(test)]
mod tests {
    use laravel::Application;
    use laravel::config::Env;
    use laravel::testing::MakesHttpRequests;
    use laravel_workos::WorkosUser;
    use laravel_workos::testing::{FakeWorkos, MemberBuilder, TestWorkos, profile};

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

    #[laravel::test(app = create)]
    async fn the_policy_reads_the_members_claims(app: Application) {
        let user = WorkosUser::from(&profile("user_02", "ada@example.com"));

        let reader = MemberBuilder::new(user.clone())
            .org("org_acme")
            .permissions(["projects:read"])
            .build();
        app.get("/orgs/org_acme/projects")
            .acting_as(&reader)
            .await
            .assert_ok()
            .assert_see("projects of org_acme");
        app.get("/orgs/org_other/projects")
            .acting_as(&reader)
            .await
            .assert_status(403);

        let no_permission = MemberBuilder::new(user.clone()).org("org_acme").build();
        app.get("/orgs/org_acme/projects")
            .acting_as(&no_permission)
            .await
            .assert_status(403);

        let admin = MemberBuilder::new(user).role("admin").build();
        app.get("/orgs/org_other/projects")
            .acting_as(&admin)
            .await
            .assert_ok();

        app.get("/orgs/org_acme/projects")
            .await
            .assert_redirect_to("/workos/login");
    }
}
