//! The demo app (U9 fills it in): AuthKit login, a policy over `Member<WorkosUser>`, logout.
//! It compiles against the crate's public API, so signature changes break CI here first.

use laravel::Application;
use laravel_workos::prelude::*;
use laravel_workos::store::MemoryStore;
use laravel_workos::{Member, WorkosUser};

/// The app.
pub fn app() -> Application {
    Application::configure()
        .with_workos::<MemoryStore>()
        .with_routing(|routing, _config| {
            routing.web(|r| {
                r.get("/", home);
            });
        })
        .create()
}

async fn home(member: Option<Member<WorkosUser>>) -> String {
    match member {
        Some(member) => format!("hello {} ({:?})", member.email, member.organization()),
        None => "hello guest".to_owned(),
    }
}

fn main() {
    // U9: `app().run()` once the provider and routes are implemented.
    let _ = app;
}
