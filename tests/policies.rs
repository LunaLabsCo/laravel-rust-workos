//! Policies over `Member<U>`: `#[policy]` with `before`, the ready-made abilities, and the
//! `Member<U>` extractors, driven through `acting_as_member` (U8a).
#![cfg(feature = "testing")]

use std::time::{SystemTime, UNIX_EPOCH};

use laravel::Application;
use laravel::auth::{Authenticatable, Authenticate, UserProvider, policy};
use laravel::config::Env;
use laravel::container::Container;
use laravel::container::Registrar;
use laravel::crypt::{Cipher, Encrypter};
use laravel::foundation::ServiceProvider;
use laravel::hash::PasswordHash;
use laravel::http::Request;
use laravel::testing::MakesHttpRequests;
use laravel_workos::abilities::{has_permission, has_role, in_organization};
use laravel_workos::testing::ActingAsMember;
use laravel_workos::{Claims, Member};

// ------------------------------------------------------------------ app

#[derive(Clone, Debug, PartialEq)]
struct User {
    id: String,
    email: String,
}

impl Authenticatable for User {
    type Id = String;

    fn auth_id(&self) -> String {
        self.id.clone()
    }

    fn auth_password(&self) -> Option<&PasswordHash> {
        None
    }

    fn remember_token(&self) -> Option<&str> {
        None
    }
}

/// The session guard's provider. Presets skip it, so it never needs a row.
struct NoUsers;

impl UserProvider for NoUsers {
    type User = User;

    async fn find(&self, _: &String) -> laravel::Result<Option<User>> {
        Ok(None)
    }

    async fn find_for_login(&self, _: &str) -> laravel::Result<Option<User>> {
        Ok(None)
    }

    async fn update_password(&self, _: &User, _: &PasswordHash) -> laravel::Result<()> {
        Ok(())
    }

    async fn update_remember_token(&self, _: &User, _: &str) -> laravel::Result<()> {
        Ok(())
    }
}

struct Project {
    org_id: String,
}

struct ProjectPolicy;

#[policy]
impl ProjectPolicy {
    fn before(m: &Member<User>) -> Option<bool> {
        m.has_role("admin").then_some(true)
    }

    pub fn update(m: &Member<User>, p: &Project) -> bool {
        m.in_org(&p.org_id) && m.can_do("projects:update")
    }
}

fn project(request: &Request) -> Project {
    let org = request.uri().path().split('/').nth(2).unwrap_or_default();
    Project {
        org_id: org.to_owned(),
    }
}

/// `#[policy]` through `request.authorize`.
async fn edit_project(request: Request) -> laravel::Result<String> {
    let project = project(&request);
    request
        .authorize::<Member<User>, _, _>(ProjectPolicy::update, &project)
        .await?;
    Ok(format!("edited {}", project.org_id))
}

async fn ability_permission(request: Request) -> laravel::Result<String> {
    request
        .authorize::<Member<User>, _, _>(has_permission::<User>, "projects:update")
        .await?;
    Ok("permission ok".into())
}

async fn ability_role(request: Request) -> laravel::Result<String> {
    request
        .authorize::<Member<User>, _, _>(has_role::<User>, "billing")
        .await?;
    Ok("role ok".into())
}

async fn ability_org(request: Request) -> laravel::Result<String> {
    request
        .authorize::<Member<User>, _, _>(in_organization::<User>, "org_01")
        .await?;
    Ok("org ok".into())
}

/// The required extractor, behind the session guard's `Authenticate`.
async fn dashboard(m: Member<User>) -> String {
    format!(
        "{} <{}> org={} role={}",
        m.workos_id(),
        m.email,
        m.organization().unwrap_or("-"),
        m.role().unwrap_or("-")
    )
}

/// The optional extractor: `None` for guests.
async fn landing(m: Option<Member<User>>) -> String {
    m.map_or_else(|| "guest".into(), |m| format!("member {}", m.id))
}

struct TestProvider;

impl ServiceProvider for TestProvider {
    fn register(&self, app: &mut Registrar) {
        app.singleton(|_: Container| async move { Ok(NoUsers) });
        app.routing().web(|route| {
            route.get("/dashboard", dashboard).middleware(Authenticate);
            route
                .get("/projects/{org}/edit", edit_project)
                .middleware(Authenticate);
            route.get("/ability/permission", ability_permission);
            route.get("/ability/role", ability_role);
            route.get("/ability/org", ability_org);
            route.get("/landing", landing);
        });
        app.routing().api(|route| {
            route.get("/landing", landing);
            route.get("/me", dashboard);
        });
    }
}

fn create() -> Application {
    Application::configure()
        .replace_env(Env::default())
        .with_config(|config, _| config.app.key = Some(Encrypter::generate_key(Cipher::Aes256Cbc)))
        .with_providers(|providers| {
            providers.add(TestProvider);
        })
        .with_auth(|auth, _| {
            auth.session::<NoUsers>();
            auth.discover(env!("CARGO_CRATE_NAME"));
        })
        .create()
}

// ------------------------------------------------------------------ members

fn now() -> i64 {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    i64::try_from(secs).unwrap()
}

/// Built from `Claims` directly so this test depends only on U8a (not on `MemberBuilder`).
fn member(org: Option<&str>, role: Option<&str>, permissions: &[&str]) -> Member<User> {
    let mut claims = Claims::new("user_01", "session_01", now() + 300);
    claims.org_id = org.map(Into::into);
    claims.role = role.map(Into::into);
    claims.roles = role.into_iter().map(Into::into).collect();
    claims.permissions = permissions.iter().map(|p| (*p).to_owned()).collect();
    let user = User {
        id: "user_01".into(),
        email: "taylor@example.com".into(),
    };
    Member::new(user, claims)
}

// ------------------------------------------------------------------ role

#[laravel::test(app = create)]
async fn before_lets_an_admin_through_without_permissions_or_org_match(app: Application) {
    let admin = member(Some("org_01"), Some("admin"), &[]);
    app.get("/projects/org_02/edit")
        .acting_as_member(&admin)
        .await
        .assert_ok()
        .assert_see("edited org_02");
}

#[laravel::test(app = create)]
async fn has_role_ability_checks_role_and_roles(app: Application) {
    let billing = member(Some("org_01"), Some("billing"), &[]);
    app.get("/ability/role")
        .acting_as_member(&billing)
        .await
        .assert_ok()
        .assert_see("role ok");

    // `billing` only in `roles`, a different primary `role`.
    let mut claims = member(Some("org_01"), Some("member"), &[]).claims().clone();
    claims.roles = vec!["member".into(), "billing".into()];
    let multi = Member::new(member(None, None, &[]).into_user(), claims);
    app.get("/ability/role")
        .acting_as_member(&multi)
        .await
        .assert_ok();

    let viewer = member(Some("org_01"), Some("viewer"), &[]);
    app.get("/ability/role")
        .acting_as_member(&viewer)
        .await
        .assert_status(403);
}

// ------------------------------------------------------------------ permission

#[laravel::test(app = create)]
async fn policy_allows_in_org_with_permission(app: Application) {
    let m = member(Some("org_01"), Some("member"), &["projects:update"]);
    app.get("/projects/org_01/edit")
        .acting_as_member(&m)
        .await
        .assert_ok()
        .assert_see("edited org_01");
}

#[laravel::test(app = create)]
async fn policy_denies_without_the_permission(app: Application) {
    let m = member(Some("org_01"), Some("member"), &["projects:view"]);
    app.get("/projects/org_01/edit")
        .acting_as_member(&m)
        .await
        .assert_status(403);
}

#[laravel::test(app = create)]
async fn policy_denies_another_organization(app: Application) {
    let m = member(Some("org_01"), Some("member"), &["projects:update"]);
    app.get("/projects/org_02/edit")
        .acting_as_member(&m)
        .await
        .assert_status(403);
}

#[laravel::test(app = create)]
async fn has_permission_ability(app: Application) {
    let ok = member(Some("org_01"), Some("member"), &["projects:update"]);
    app.get("/ability/permission")
        .acting_as_member(&ok)
        .await
        .assert_ok()
        .assert_see("permission ok");

    let without = member(Some("org_01"), Some("member"), &[]);
    app.get("/ability/permission")
        .acting_as_member(&without)
        .await
        .assert_status(403);
}

// ------------------------------------------------------------------ missing org

#[laravel::test(app = create)]
async fn without_an_org_permissions_do_not_count(app: Application) {
    // Q6: org is optional; `can_do` is false without one, even if the token lists the permission.
    let m = member(None, Some("member"), &["projects:update"]);
    app.get("/projects/org_01/edit")
        .acting_as_member(&m)
        .await
        .assert_status(403);
    app.get("/ability/permission")
        .acting_as_member(&m)
        .await
        .assert_status(403);
}

#[laravel::test(app = create)]
async fn in_organization_ability(app: Application) {
    let in_org = member(Some("org_01"), None, &[]);
    app.get("/ability/org")
        .acting_as_member(&in_org)
        .await
        .assert_ok()
        .assert_see("org ok");

    let other = member(Some("org_02"), None, &[]);
    app.get("/ability/org")
        .acting_as_member(&other)
        .await
        .assert_status(403);

    let none = member(None, None, &[]);
    app.get("/ability/org")
        .acting_as_member(&none)
        .await
        .assert_status(403);
}

#[laravel::test(app = create)]
async fn a_member_without_an_org_still_signs_in(app: Application) {
    let m = member(None, None, &[]);
    app.get("/dashboard")
        .acting_as_member(&m)
        .await
        .assert_ok()
        .assert_see("user_01 <taylor@example.com> org=- role=-");
}

// ------------------------------------------------------------------ extractors

#[laravel::test(app = create)]
async fn required_member_extractor_sees_the_claims(app: Application) {
    let m = member(Some("org_01"), Some("member"), &[]);
    app.get("/dashboard")
        .acting_as_member(&m)
        .await
        .assert_ok()
        .assert_see("user_01 <taylor@example.com> org=org_01 role=member");
}

#[laravel::test(app = create)]
async fn optional_member_is_none_for_guests_and_some_for_members(app: Application) {
    app.get("/landing").await.assert_ok().assert_see("guest");
    app.get("/api/landing")
        .await
        .assert_ok()
        .assert_see("guest");

    let m = member(Some("org_01"), None, &[]);
    app.get("/landing")
        .acting_as_member(&m)
        .await
        .assert_ok()
        .assert_see("member user_01");
    app.get("/api/landing")
        .acting_as(&m)
        .await
        .assert_ok()
        .assert_see("member user_01");
}

#[laravel::test(app = create)]
async fn required_member_extractor_rejects_guests(app: Application) {
    app.get("/api/me").await.assert_status(401);
}

/// This app doesn't install our provider, so its `web` routes don't run `WorkosSession`: without
/// it, authorizing a guest against `Member<U>` is the framework's 500 (no guard serves
/// `Member<U>`). With the provider, the middleware turns it into a 403 on `web` routes:
/// `session_middleware.rs`, `a_guest_authorizing_against_member_gets_403_not_500`. Routes outside
/// the `web` group keep the 500 (see `abilities.rs`).
#[laravel::test(app = create)]
async fn without_the_session_middleware_a_guest_authorizing_against_member_is_a_server_error(
    app: Application,
) {
    app.get("/ability/permission").await.assert_status(500);
}
