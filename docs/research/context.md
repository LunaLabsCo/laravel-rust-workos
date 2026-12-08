# Context: laravel-rust-workos crate planning

We are planning a community Rust crate that adds WorkOS AuthKit to Laravel Rust (the Laravel
framework written in Rust, crate `laravel-rust` on crates.io, imported as `laravel::`, source at
https://github.com/laravel/rust-framework). The repo is the empty git repo
/mnt/repos/lunalabsco/laravel-rust-workos (remote github.com/LunaLabsCo/laravel-rust-workos).
Working package name: `laravel-rust-workos` (lib name `laravel_workos`); `laravel-workos-rs` was the
earlier candidate. It is a Luna Labs community package, not affiliated with Laravel or WorkOS.

Local sources already downloaded (read these, they are the ground truth, not docs from memory):
- laravel-rust 0.2.0 and its subcrates: /home/samuel/.cargo/registry/src/index.crates.io-1949cf8c6b5b557f/laravel-rust-0.2.0, /home/samuel/.cargo/registry/src/index.crates.io-1949cf8c6b5b557f/laravel-rust-http-0.2.0,
  /home/samuel/.cargo/registry/src/index.crates.io-1949cf8c6b5b557f/laravel-rust-core-0.2.0 (and other laravel-rust-*-0.2.0 dirs there)
- workos 3.7.0 (official WorkOS Rust SDK): /home/samuel/.cargo/registry/src/index.crates.io-1949cf8c6b5b557f/workos-3.7.0
- A probe Cargo project pinning both: /tmp/claude-1000/-mnt-repos-lunalabsco-laravel-rust-workos/07918e6c-60f2-453f-ab77-86f911abe6bf/scratchpad/probe

Findings from earlier research (verify, don't trust blindly):
- Auth is trait-based: `Authenticatable` (auth_id, auth_password -> Option, remember_token -> Option),
  `UserProvider` (find, find_for_login, update_password, update_remember_token, mark_email_as_verified),
  `RequestGuard` (user(&Request)), and `AuthConfig::session::<P: UserProvider>()` — one session guard per app.
  All in laravel-rust-http src/auth/mod.rs. The Active Record provider `model::Users<T>` only exists with the
  `database` feature. Auth tests use an in-memory provider with no database.
- Packages plug in via `ServiceProvider` (laravel-rust src/foundation/provider.rs): config / register(&mut Registrar) / boot.
- `auth.discover("crate_name")` finds pages marked `#[auth::page(login)]`.
- Hidden items `UserProvider::__id_column` / `__resolve` and `auth::user_id` (database-only) are leak points.
- The PHP reference, laravel/workos v0.7 (https://github.com/laravel/workos, ~600 lines): AuthKitLoginRequest,
  AuthKitAuthenticationRequest (callback: state check, code exchange, find/create/update local user, login,
  store access+refresh tokens in session), ValidateSessionWithWorkOS middleware (JWKS check, refresh, logout on fail),
  AuthKitLogoutRequest, password/email change and account deletion passthroughs, a plain User DTO.
- Desired shape so far: Cargo features `store-db` (db::query! builder, no models), `store-model` (Active Record),
  `store-workos` (no local table, API + cache), `store-memory` (tests/previews/agent sandboxes);
  `session-laravel` vs `session-sealed` (WorkOS sealed cookie, stateless). Orgs/roles/permissions from the token
  feed Laravel policies. Webhooks become Laravel events. A testing module (memory store, acting_as, fake WorkOS client).
- Plan is: ship as our own crate first, send small upstream PRs to rust-framework (e.g. make __id_column/__resolve public).
