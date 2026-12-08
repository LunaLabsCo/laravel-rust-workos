# Upstream PRs

These are changes to [laravel/rust-framework](https://github.com/laravel/rust-framework) and [workos/workos-rust](https://github.com/workos/workos-rust) that would remove workarounds from this crate. They are ordered by value: how much code, risk or user friction each one removes. Nothing here is filed yet.

Line references are to v0.1.0. The `FW-`/`WO-` ids match `docs/PLAN.md` §5. Items that the v0.1 units found are marked **new**.

## laravel/rust-framework

| # | PR | What it removes from our crate |
| --- | --- | --- |
| FW-2 | **Public request-user access.** A stable `Request::set_user::<U>()` (or a public `RequestUser::insert`) and `RequestUser` re-exported from `laravel::auth`, plus `Authenticate::via_optional::<G>()` and `Ok(None)` for guests on routes without a session | The exact `laravel-rust-http =0.2.0` dependency (`Cargo.toml`) and every `laravel_http::auth::RequestUser` call: `src/session/laravel.rs:94` and `:253-255` (insert and test-preset mirroring), and the `Member<U>` extractors in `src/member.rs`. It is our riskiest dependency: a hidden API that any 0.2.x can change. |
| FW-2b | **new: middleware access to `Auth`.** A public `Request::parts()` (or `Request::auth::<U>()`) so middleware and handlers that take `Request` can call `Auth::of` | The `into_http()` → `into_parts()` → `from_http()` round trip in `logout_user` (`src/session/laravel.rs:235-239`), the callback (`src/routes/callback.rs:81`) and logout (`src/routes/logout.rs:56`). The round trip resets per-request caches, which is subtle. |
| FW-1 | **new as a concrete ask: `Registrar::auth(&mut self) -> &mut AuthConfig`**, like `routing()` and `middleware()` | `WithWorkos` (`src/builder.rs`) and the public `laravel_workos::auth::<S>()` (`src/auth.rs`). Setup becomes `providers.add(WorkosServiceProvider::<S>::new())`, the same as any other package. |
| FW-11 | **new: a guest `authorize` should be a 403, not a 500.** `request.authorize::<U, ..>` for a type `U` that no guard serves (or for a guest) should deny like any other ability | `is_guest_authorizing_member` and `guest_denied` (`src/session/laravel.rs:205-228`). These match the framework's 500 on its error message text, which is safe only because of the exact pin. They also only cover `web` routes, where our middleware runs. |
| FW-3 | Public `AuthConfig::login_page(handler)` / `home_page(handler)` (stabilize `__page`) | Our call to the `#[doc(hidden)]` `__page`/`__PageKind` in `mark_login_page` (`src/auth.rs:28-39`) |
| FW-4 | **new as a concrete ask: additive `EncryptCookies` exclusions.** `EncryptCookies::also_except([..])`, or a registrar hook that appends to the app's list | The planned replace-plus-helper approach in sealed mode (`src/session/sealed.rs`, `encrypt_cookies_except`, v0.3). `EncryptCookies::except` replaces the list, so without this, our replacement and an app's own except-list overwrite each other, and the app must call our helper instead. |
| FW-5 | Public `cookie::queue(cookie)` | Lets `WorkosGuard` (v0.3) refresh the sealed cookie without our middleware owning the response |
| FW-6 | Framework auth events (`Login`, `Logout`, `Authenticated`, `Registered`) | Our `SignedIn`, `SignedOut` and `UserRegistered` (`src/events.rs`) become thin bridges, or go away |
| FW-9 | A context-free HTTP client mode (or `client::try_current`) | The `Context::current()` guard in `LaravelTransport` (`src/client.rs:32-34`) |
| FW-7 | `#[auth(no_password)]` / `#[auth(no_remember_token)]` on the `Authenticatable` derive | The dummy `password`/`remember_token` columns that `store-model` (v0.2) will require |
| FW-8 | Stabilize `UserProvider::ID_COLUMN` | A hidden override for the `unique` ignore-user rule, if `DbStore`/`ModelStore` need it |
| FW-10 | `social::Tokens::raw()` + a JSON exchange option | Would allow an optional `social("workos")` driver bridge (not planned) |

## workos/workos-rust

| # | PR | What it removes from our crate |
| --- | --- | --- |
| WO-1 | **new as a concrete ask: a public access-token verifier with typed claims.** `verify_access_token(token) -> AccessTokenClaims`, with `roles`, `permissions`, `feature_flags`, `entitlements`, `iss`, `client_id` and an `extra` map | Our biggest hack. Today the `Verifier` re-seals the stored tokens under a per-process throwaway key just to call `SessionManager::authenticate` (`src/verify.rs`, `ephemeral_key`, `:73-100`). It then base64-decodes the verified payload again for the claims `SessionState` drops (`Claims::decode_unverified`, `src/claims.rs:63`; `payload`, `src/verify.rs:151`). It would also give a clean bearer-token guard (F3). |
| WO-2 | **Optional `aws-lc-rs`.** A `ring` crypto backend, with `aws-lc-rs` behind a feature | The `cmake` + C compiler requirement for every user, and the second crypto stack next to Laravel Rust's `ring` (README, Install). `jsonwebtoken` in `testing` would follow. |
| WO-5 | **new as a concrete ask: a clock hook for `SessionManager`** (an injectable `now`) | `TokenBuilder::expired()` minting a past `exp` (`src/testing/mint.rs:94`). App tests could then use Laravel's `travel` to expire sessions, instead of minting expired tokens. |
| WO-6 | `SessionState` with `Option` fields and a reason enum | Our string-to-enum mapping `Reason::parse` (`src/error.rs:262`) |
| WO-3 | Several passwords for unsealing in `SessionManager` (rotation) | The try-each-password loop that sealed mode (v0.3) needs for `WORKOS_COOKIE_PREVIOUS_PASSWORDS` |
| WO-8 | **new as a concrete ask: a reqwest 0.13 transport** (or a feature for it). The SDK's default transport is reqwest 0.12, while Laravel Rust uses 0.13 | Lets apps that don't need `client::fake()` drop our `LaravelTransport` (`src/client.rs`) and its app-context guard. We'd likely keep ours for fakes. The main gain is that `default-features = false` stops being mandatory to avoid two reqwests. |
| WO-4 | A tagged webhook `Event` enum | The `match event.event` table in `webhooks::events::dispatch` (v0.2) |
| WO-7 | Per-resource Cargo features | Compile time: the SDK has about 1,100 generated files, and we use users, sessions and events |

## After they land

F5 in `docs/PLAN.md` collects the cleanups. Each one is a breaking change only where it removes public API (`WithWorkos`, `laravel_workos::auth`). Those get a deprecation release first.
