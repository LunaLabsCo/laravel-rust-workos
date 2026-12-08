//! The demo app: AuthKit login, your own sign-in page, a policy over `Member<WorkosUser>`, logout.
//!
//! It compiles against the crate's public API, so signature changes break CI here first, and its
//! tests run the whole flow against the in-process `FakeWorkos`.
//!
//! Two ways in, side by side:
//! - `GET /workos/login`: hosted AuthKit (the app's login page, where `Authenticate` sends guests);
//! - `GET /login`: the app's own sign-in page (`signin` feature). One handler renders every step
//!   (password, verify the email, TOTP, …) as plain HTML, switching on `signin::props(..).step`;
//!   its forms post to the crate's routes under `/workos`, which come back here for each step.
//!
//! To try it against a real WorkOS environment, set `APP_KEY`, `WORKOS_CLIENT_ID`,
//! `WORKOS_API_KEY` and `WORKOS_REDIRECT_URL` (`http://localhost:8000/workos/callback`, also
//! registered in the WorkOS dashboard), then `cargo run -p demo`. Users live in memory
//! (`MemoryStore`), so a restart forgets them; a real app picks `WorkosApiStore` or `DbStore`.

use std::collections::BTreeMap;
use std::process::ExitCode;

use laravel::Application;
use laravel::auth::{Authenticate, Authenticated, Authorizable, policy};
use laravel::foundation::ApplicationBuilder;
use laravel::http::Request;
use laravel::session::Session;
use laravel::view::Html;
use laravel_workos::prelude::*;
use laravel_workos::signin::{self, PendingSignIn, Props, Step};
use laravel_workos::store::MemoryStore;
use laravel_workos::{Member, WorkosUser};

/// The app, before `create()`, so tests can swap in a fake WorkOS.
pub fn builder() -> ApplicationBuilder {
    Application::configure()
        .with_workos::<MemoryStore>()
        .with_routing(|routing, _config| {
            routing.web(|r| {
                r.get("/", home);
                // `WORKOS_SIGNIN_LOGIN_PAGE`'s default: every step comes back here.
                r.get("/login", sign_in_page);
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
///
/// Takes the `Member<WorkosUser>` extractor and calls `member.authorize(..)`, rather than
/// `request.authorize::<Member<WorkosUser>, ..>`: a user without a WorkOS session gets the same
/// `403` either way, but the framework logs an error for the latter (FW-14 upstream).
async fn projects(member: Member<WorkosUser>, request: Request) -> laravel::Result<String> {
    let org = Organization {
        id: request
            .uri()
            .path()
            .split('/')
            .nth(2)
            .unwrap_or_default()
            .to_owned(),
    };
    member
        .authorize(OrganizationPolicy::view_projects, &org)
        .await?;
    Ok(format!("projects of {}", org.id))
}

/// `GET /login`: the app's own sign-in page, every step from one handler.
///
/// [`signin::props`] says which step the visitor is on (`None`: nothing pending yet) and which
/// methods are on; the page draws that step's form. Each form posts to one of the crate's routes,
/// which answers with a redirect back here (the next step, or the same one with an error), or to
/// the intended page once signed in. A real app renders the same props with its view engine or
/// Inertia; this demo has neither, so it writes HTML by hand.
async fn sign_in_page(pending: Option<PendingSignIn>, request: Request) -> laravel::Result<Html> {
    let props = signin::props(&request, pending.as_ref()).await?;
    let session = request.extension::<Session>().cloned();
    let token = session.as_ref().map(Session::token).unwrap_or_default();
    // A form only gets `POST`; method spoofing turns `_method` into the route's verb.
    let form = |action: &str, method: Option<&str>, fields: &str, button: &str| {
        let spoof = method.map_or_else(String::new, |method| {
            format!(r#"<input type="hidden" name="_method" value="{method}">"#)
        });
        format!(
            r#"<form method="POST" action="{action}"><input type="hidden" name="_token" value="{}">{spoof}{fields}<button>{button}</button></form>"#,
            escape(&token)
        )
    };
    let code = r#"<input name="code" inputmode="numeric" autocomplete="one-time-code" required>"#;
    let email = escape(props.email.as_deref().unwrap_or_default());

    let body = match props.step {
        None => {
            let mut body = form(
                "/workos/login",
                None,
                r#"<input name="email" type="email" required><input name="password" type="password" required>"#,
                "Sign in",
            );
            body.push_str(r#"<p><a href="/workos/login">Continue with AuthKit</a></p>"#);
            if props.methods.reset_password {
                body.push_str(&form(
                    "/workos/forgot-password",
                    None,
                    r#"<input name="email" type="email" required>"#,
                    "Email me a reset link",
                ));
            }
            body
        }
        Some(Step::VerifyEmail) => format!(
            "<h1>Check your email</h1><p>We sent a code to {email}.</p>{}{}",
            form("/workos/email/verify", None, code, "Verify"),
            form(
                "/workos/email/verification-notification",
                None,
                "",
                "Send a new code"
            ),
        ),
        Some(Step::MagicCode) => format!(
            "<h1>Enter your code</h1><p>We sent a code to {email}.</p>{}",
            form("/workos/magic-code/verify", None, code, "Sign in"),
        ),
        Some(Step::TwoFactor) => format!(
            "<h1>Two-factor authentication</h1><p>Enter the code from your authenticator app.</p>{}",
            form("/workos/two-factor-challenge", None, code, "Verify"),
        ),
        Some(Step::TwoFactorEnrol) => {
            let totp = props.totp.as_ref();
            format!(
                r#"<h1>Set up two-factor authentication</h1><img alt="QR code" src="{}"><p>Or type the key <code>{}</code>.</p>{}"#,
                escape(totp.map(|t| t.qr_code.as_str()).unwrap_or_default()),
                escape(totp.map(|t| t.secret.as_str()).unwrap_or_default()),
                form("/workos/two-factor-challenge", None, code, "Verify"),
            )
        }
        Some(Step::Organization) => {
            let choices: String = props
                .organizations
                .iter()
                .map(|org| {
                    format!(
                        r#"<label><input type="radio" name="organization_id" value="{}" required> {}</label>"#,
                        escape(&org.id),
                        escape(&org.name)
                    )
                })
                .collect();
            format!(
                "<h1>Choose an organization</h1>{}",
                form("/workos/organization", None, &choices, "Continue")
            )
        }
        Some(Step::Radar) => format!(
            "<h1>Confirm it's you</h1><p>We sent a code to {email}.</p>{}",
            form("/workos/radar-challenge", None, code, "Continue"),
        ),
        Some(other) => format!("<p>Step {other} isn't drawn by this demo.</p>"),
    };
    let restart = if props.step.is_some() {
        form("/workos/pending", Some("DELETE"), "", "Use another account")
    } else {
        String::new()
    };
    Ok(Html::raw(format!(
        "<!doctype html><title>Sign in</title>{}{}{body}{restart}",
        flashed(session.as_ref()),
        step_marker(&props),
    )))
}

/// The flashed `status` and field errors (`errors.{form}.{field}`, as `with_errors` stores them).
fn flashed(session: Option<&Session>) -> String {
    let Some(session) = session else {
        return String::new();
    };
    let mut html = String::new();
    if let Some(status) = session.get::<String>("status") {
        html.push_str(&format!(r#"<p role="status">{}</p>"#, escape(&status)));
    }
    let forms = session
        .get::<BTreeMap<String, BTreeMap<String, Vec<String>>>>("errors")
        .unwrap_or_default();
    for (field, messages) in forms.values().flatten() {
        for message in messages {
            html.push_str(&format!(
                r#"<p role="alert" data-field="{}">{}</p>"#,
                escape(field),
                escape(message)
            ));
        }
    }
    html
}

/// The step, as a `data-step` attribute for scripts and tests.
fn step_marker(props: &Props) -> String {
    let step = props.step.map_or("sign-in", Step::as_str);
    format!(r#"<main data-step="{step}"></main>"#)
}

/// Escapes text for HTML content and attribute values.
fn escape(text: &str) -> String {
    let mut escaped = String::with_capacity(text.len());
    for c in text.chars() {
        match c {
            '&' => escaped.push_str("&amp;"),
            '<' => escaped.push_str("&lt;"),
            '>' => escaped.push_str("&gt;"),
            '"' => escaped.push_str("&quot;"),
            '\'' => escaped.push_str("&#39;"),
            c => escaped.push(c),
        }
    }
    escaped
}

fn main() -> ExitCode {
    builder().run()
}

#[cfg(test)]
mod tests {
    use laravel::Application;
    use laravel::config::Env;
    use laravel::testing::MakesHttpRequests;
    use laravel::testing::{TestRequest, TestResponse};
    use laravel_workos::WorkosUser;
    use laravel_workos::testing::{
        Continue, FakeWorkos, MemberBuilder, TestWorkos, profile, sign_in,
    };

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
        let fake = FakeWorkos::new("client_demo")
            .user(profile("user_01", "taylor@example.com"))
            // For the app's own sign-in page: a password user who hasn't verified their email.
            .user_with_password(profile("user_ada", ADA).unverified(), "secret");
        TestWorkos::install(super::builder().replace_env(env), &fake).create()
    }

    const ADA: &str = "ada@example.net";

    #[laravel::test(app = create)]
    async fn login_dashboard_logout(app: Application) {
        app.get("/").await.assert_see("hello guest");

        let guest = app.get("/dashboard").await;
        guest.assert_redirect_to("/workos/login");

        // Login → AuthKit (the fake) → callback, as WorkOS user `user_01`.
        let callback = sign_in(&app, "user_01").from(&guest).await;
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

    /// A form post from the sign-in page, with the session so far.
    fn post_from_page(app: &Application, uri: &str, after: &TestResponse) -> TestRequest {
        app.post(uri)
            .header("sec-fetch-site", "same-origin")
            .from("/login")
            .with_cookies_from(after)
    }

    /// The sign-in page as the visitor sees it after `after`, on `step`.
    async fn page_at(app: &Application, after: &TestResponse, step: &str) -> TestResponse {
        let page = app.get("/login").with_cookies_from(after).await;
        page.assert_ok()
            .assert_see_html(&format!(r#"data-step="{step}""#));
        page
    }

    #[laravel::test(app = create)]
    async fn own_page_password_then_verify_email_then_mfa(app: Application) {
        let fake = FakeWorkos::current().await;
        // Once the email is verified, the organization's policy asks for a TOTP code.
        fake.next_email_verification(Continue::TwoFactor);

        let page = app.get("/login").await;
        page.assert_ok()
            .assert_see_html(r#"data-step="sign-in""#)
            .assert_see_html(r#"action="/workos/login""#)
            .assert_see_html(r#"<a href="/workos/login">Continue with AuthKit</a>"#);

        // 1. Password: WorkOS wants the email verified first; the step comes back to this page.
        let password = post_from_page(&app, "/workos/login", &page)
            .form([("email", ADA), ("password", "secret")])
            .await;
        password.assert_redirect_to("/login");
        password.assert_guest();
        let page = page_at(&app, &password, "verify-email").await;
        page.assert_see("We sent a code to ada@example.net.")
            .assert_see_html(r#"action="/workos/email/verify""#)
            .assert_see_html(r#"name="_method" value="DELETE""#);

        // A wrong code is a field error, shown on the same step.
        let wrong = post_from_page(&app, "/workos/email/verify", &page)
            .form([("code", "000000")])
            .await;
        wrong.assert_redirect_to("/login");
        page_at(&app, &wrong, "verify-email")
            .await
            .assert_see_html(r#"role="alert" data-field="code""#)
            .assert_see("The code is invalid or has expired.");

        // 2. The emailed code: verified, and now the TOTP step.
        let code = fake
            .last_verification_code(ADA)
            .expect("a verification code");
        let verified = post_from_page(&app, "/workos/email/verify", &wrong)
            .form([("code", code.as_str())])
            .await;
        verified.assert_redirect_to("/login");
        verified.assert_guest();
        let page = page_at(&app, &verified, "two-factor").await;
        page.assert_see_html(r#"action="/workos/two-factor-challenge""#);

        // 3. The authenticator's code: signed in, on the home page.
        let signed_in = post_from_page(&app, "/workos/two-factor-challenge", &page)
            .form([("code", "123456")])
            .await;
        signed_in.assert_redirect_to("/");
        signed_in.assert_authenticated();
        app.get("/dashboard")
            .with_cookies_from(&signed_in)
            .await
            .assert_see("dashboard for ada@example.net");
    }

    #[laravel::test(app = create)]
    async fn own_page_shows_the_qr_code_to_enrol(app: Application) {
        let fake = FakeWorkos::current().await;
        fake.next_email_verification(Continue::TwoFactorEnrol);

        let password = post_from_page(&app, "/workos/login", &app.get("/login").await)
            .form([("email", ADA), ("password", "secret")])
            .await;
        let code = fake
            .last_verification_code(ADA)
            .expect("a verification code");
        let verified = post_from_page(&app, "/workos/email/verify", &password)
            .form([("code", code.as_str())])
            .await;
        let page = page_at(&app, &verified, "two-factor-enrol").await;
        page.assert_see_html(r#"<img alt="QR code" src="data:image/png;base64,"#);

        let signed_in = post_from_page(&app, "/workos/two-factor-challenge", &page)
            .form([("code", "123456")])
            .await;
        signed_in.assert_authenticated();
    }

    #[laravel::test(app = create)]
    async fn use_another_account_starts_over(app: Application) {
        let password = post_from_page(&app, "/workos/login", &app.get("/login").await)
            .form([("email", ADA), ("password", "secret")])
            .await;
        let page = page_at(&app, &password, "verify-email").await;

        let restart = post_from_page(&app, "/workos/pending", &page)
            .form([("_method", "DELETE")])
            .await;
        restart.assert_redirect_to("/login");
        page_at(&app, &restart, "sign-in").await;
    }
}
