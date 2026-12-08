# laravel-rust-workos

[WorkOS AuthKit](https://workos.com/docs/user-management) for [Laravel Rust](https://github.com/laravel/rust-framework): login, sessions, organization roles and permissions, and user sync.

> **Unaffiliated community package.** This crate is not made, endorsed or supported by Laravel or WorkOS. The `laravel-rust-` prefix follows the framework's naming so the crate is easy to find; it doesn't make the crate official. It follows the PHP [`laravel/workos`](https://github.com/laravel/workos) package wherever Rust and Laravel Rust allow.

> **Status: pre-release scaffold (v0.1 in progress).** The public API is in place, but most bodies are still `todo!()`. Don't use it in an app yet.

## Setup

```toml
[dependencies]
laravel-rust-workos = "0.1"
```

```rust
use laravel::Application;
use laravel_workos::{WithWorkos, store::WorkosApiStore};

pub fn app() -> Application {
    Application::configure()
        .with_workos::<WorkosApiStore>() // our provider + the session guard (one line)
        .with_routing(|routing, _config| { /* your routes */ })
        .create()
}
```

`.env`:

```dotenv
WORKOS_CLIENT_ID=client_...
WORKOS_API_KEY=sk_...
WORKOS_REDIRECT_URL=https://app.test/workos/callback
```

You get `GET /workos/login`, `GET /workos/callback` and `POST /workos/logout`. Guests that hit an `Authenticate` route are sent to the login page.

## Policies

Handlers and policies take a `Member<U>`: your user plus the verified WorkOS claims (organization, role, roles, permissions).

```rust
use laravel::auth::policy;
use laravel_workos::Member;

#[policy]
impl ProjectPolicy {
    fn before(m: &Member<User>) -> Option<bool> { m.has_role("admin").then_some(true) }
    pub fn update(m: &Member<User>, p: &Project) -> bool {
        m.in_org(&p.org_id) && m.can_do("projects:update")
    }
}
```

## Features

| Feature | Enables | Default |
| --- | --- | --- |
| `session-laravel` | tokens in the Laravel session; `with_workos::<Store>()` | yes |
| `session-sealed` | tokens in a sealed cookie; `with_workos_sealed()` (v0.3) | no |
| `store-workos` | `WorkosApiStore`: users from the WorkOS API, cached in the Laravel cache | yes |
| `store-memory` | `MemoryStore`: in-memory, seedable | no |
| `store-db` | `DbStore`: a `users` table with a `workos_id` column, plus a migration | no |
| `store-model` | `ModelStore<M>` over your own model (v0.2) | no |
| `sqlite` / `postgres` / `mysql` | the matching Laravel Rust database driver | no |
| `webhooks` | `POST /webhooks/workos`, user sync, typed events, Events API poller (v0.2) | no |
| `testing` | token minting, an in-process fake WorkOS, `acting_as_member` | no |

`session-laravel` needs a store. `store-db` and `store-model` need a database driver: add `sqlite`, `postgres` or `mysql` (or `laravel-rust/database-<driver>` in your app), otherwise Laravel Rust's own build error asks for one.

## Compatibility

| laravel-rust-workos | laravel-rust | workos | MSRV |
| --- | --- | --- | --- |
| 0.1 | =0.2.0 | =3.7.0 | 1.99 |

Laravel Rust's subcrates pin each other exactly, so every framework release needs a release of this crate.

The `workos` SDK builds `aws-lc-rs`, which needs `cmake` and a C compiler.

## Development

```sh
cargo test
cargo xtask matrix          # the CI feature matrix, locally (needs cargo-hack)
cargo xtask matrix --list   # just print the rows
```

The design and build plan live in [`docs/PLAN.md`](docs/PLAN.md), and the decisions that override it live in [`docs/DECISIONS.md`](docs/DECISIONS.md).
