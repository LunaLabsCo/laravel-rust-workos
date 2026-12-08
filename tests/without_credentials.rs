//! An app with our provider but no WorkOS credentials (such as its test suite before anyone set
//! `WORKOS_*`): guests and users who didn't sign in with WorkOS never need the WorkOS client. Only
//! our login and callback (and a refresh) report the missing credential, like PHP.

#![cfg(all(feature = "store-workos", feature = "session-laravel"))]

use laravel::Application;
use laravel::auth::Authenticate;
use laravel::testing::MakesHttpRequests;
use laravel_workos::WithWorkos;
use laravel_workos::store::WorkosApiStore;

async fn home() -> &'static str {
    "home"
}

fn create() -> Application {
    Application::configure()
        .for_testing(env!("CARGO_MANIFEST_DIR"))
        .with_env(
            "APP_KEY",
            "base64:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
        )
        .with_workos::<WorkosApiStore>()
        .with_routing(|routing, _| {
            routing.web(|r| {
                r.get("/", home);
                r.get("/private", home).middleware(Authenticate);
            });
        })
        .create()
}

#[laravel::test(app = create)]
async fn guests_never_need_the_workos_client(app: Application) {
    app.get("/").await.assert_ok().assert_see("home");
    // `Authenticate` builds the guard's provider (and so the store) to look for a user.
    app.get("/private")
        .await
        .assert_redirect_to("/workos/login");
}

#[laravel::test(app = create)]
async fn the_login_route_reports_the_missing_credential(app: Application) {
    let login = app.get("/workos/login").await;
    login.assert_server_error();
    let error = login.error().expect("the error").to_string();
    assert!(error.contains("WORKOS_CLIENT_ID"), "{error}");
}
