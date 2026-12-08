# laravel-rust-workos: architecture and build plan

Date: 2026-12-07. Targets **laravel-rust 0.2.0** and **workos 3.7.0** (MSRV 1.99, edition 2024).

This plan builds on:

- `findings-framework.md` (citations `lr/`, `http/`, `core/`, `client/`)
- `findings-workos.md` (citations `wos/`)
- the probe crates `probe/pkg` and `probe/pkg-workos`, which already compile and pass 8/8 and 2/2 tests
- the three design pages: roles (Q3–Q7), webhooks (Q8–Q12) and sealed sessions (Q13–Q17)

**Status (v0.1.0, 2026-12-07):** M0 and v0.1 are built (§4 has a status per unit). The user answered Q3–Q20; `docs/DECISIONS.md` records the answers, and they override this plan wherever the two differ. The ⟲ markers below show where an answer changed the plan. The text after each marker is kept as the design record, and the "as built" notes say which branch was taken. The upstream PR list moved to `docs/UPSTREAM.md`.

What v0.1 changed from the recommended plan:

- **Q15 (refresh/logout): like PHP.** Any verify failure a refresh could fix triggers one refresh. A failed refresh logs the user out, including during a WorkOS or JWKS outage. There is no "503 and keep the session" branch.
- **Q5 (org switching): none in v0.1.** There is no `routes/organization.rs`, no `OrganizationSwitched` event, and U8b was dropped.
- **Q6 (missing org): each policy decides.** There is no `RequireOrganization` and no `middleware.rs`.
- **U0 follow-up: no `CurrentMember<U>` extension.** `RequestUser::insert` alone feeds every extractor.

---

## 0. Summary

- **Layout:** one published crate, `laravel-rust-workos` (lib `laravel_workos`), in a small Cargo workspace. The other members are an unpublished example app and an `xtask`.
  - A proc-macro crate appears only if typed permissions (Q7-C) is chosen.
- **App setup:** one line in `main`, `.with_workos::<Store>()`. It is an extension trait that adds our `ServiceProvider` and makes the `with_auth` call a package can't make itself (L1).
- **Modes:** two session modes, `session-laravel` (default) and `session-sealed`, plus four stores.
  - Each store is its own type, and the app names the one it wants.
  - Features are additive. The only `compile_error!` guards cover real holes: no session mode at all, or `session-laravel` with no store.
- **Policies:** they see `Member<U>`, the app's user plus the verified WorkOS claims (org, role, roles, permissions) (Q3-A).
  - The claims come only from the access token (Q4-A), which is verified with the SDK's own checks.
  - In `session-laravel`, our middleware re-seals the stored tokens with a per-process throwaway key and calls `SessionManager::authenticate`. No `jsonwebtoken` is needed outside tests.
- **Milestones:**
  - v0.1: login, session-laravel, memory/workos/db stores, roles base, testing kit
  - v0.2: webhooks and poller, store-model, account passthroughs
  - v0.3: session-sealed
  - v0.4: FGA, typed permissions, bearer API guard, cleanups after upstream PRs
- **Effort:** about 20 agent-hours to v0.1, done as 1 serial unit and then up to 5 parallel worktrees.

---

## 1. Crate architecture

### 1.1 Single crate or workspace

| Option | Verdict |
| --- | --- |
| One crate, features for everything | **Chosen** for the published surface. One version to pin and one docs.rs page. `testing` can reach internals (the fake transport, the token mint) without making them public API. Features unify in the app anyway. |
| core + testing + macros crates | Rejected for now. A separate `-testing` crate would force `pub` internals and a second version to keep in lockstep with `=0.2.0` pins. There is no macro yet. |

The repository is a workspace whose root package is the crate:

```
laravel-rust-workos/            (repo root = the published crate)
├─ Cargo.toml                   [package] + [workspace] members = ["examples/demo", "xtask"]
├─ src/ …                       (module tree below)
├─ tests/                       integration tests, one file per flow
├─ tests/fixtures/              RSA test key (PEM) + JWKS JSON, sample webhook bodies
├─ examples/demo/               publish = false: a full Laravel Rust app (login, policies, webhooks)
├─ xtask/                       publish = false: `cargo xtask matrix` runs the CI feature matrix locally
└─ .github/workflows/ci.yml
```

> ⟲ **If permission typing (Q7) includes "typed permissions":** add a `laravel-rust-workos-macros` proc-macro member for `#[derive(WorkosPermission)]`, re-exported behind a `macros` feature. Releases then go out in lockstep.

### 1.2 Module tree

The ⟲ marks show which modules depend on an unanswered question.

```
src/
├─ lib.rs              re-exports, feature guards (compile_error!), `prelude`
├─ config.rs           WorkosConfig (Clone): env WORKOS_*, defaults, boot-time validation
├─ error.rs            crate Error + Reason enums; maps workos::Error and SessionState.reason strings; into laravel::Error
├─ builder.rs          `WithWorkos` extension trait on ApplicationBuilder (with_workos::<S>(), with_workos_sealed())
├─ provider.rs         WorkosServiceProvider<S>: config defaults, singletons, routes, middleware, listeners, commands
├─ auth.rs             `auth::<S>(&mut AuthConfig, &Config)`: session guard + conditional login-page mark (__page)
├─ client.rs           LaravelTransport (from the probe) + context guard; `Workos` service = workos::Client + one JwksHelper
├─ claims.rs           Claims {sub, sid, org_id, role, roles, permissions, entitlements, feature_flags, exp, impersonator}; payload decode
├─ verify.rs           Verifier: ephemeral-key seal → SessionManager::authenticate → Verified{claims, needs_refresh, reason}
├─ member.rs           Member<U> (Authenticatable, Deref<U>), has_role/can_do/in_org/organization(); extractors   ⟲ Q3
├─ abilities.rs        ready-made abilities: has_permission, has_role, in_organization (generic over Member<U>) ⟲ Q3, Q7
├─ events.rs           SignedIn, SignedOut, SessionRefreshed, SessionInvalidated, UserRegistered
├─ refresh.rs          single-flight refresh per sid (process-local), Q15 failure policy                          ⟲ Q15
├─ session/
│  ├─ mod.rs           TokenSet (access, refresh, impersonator, pending login state), shared logic
│  ├─ laravel.rs       [session-laravel] WorkosSession<S> web middleware: verify → refresh → write back → insert Member
│  └─ sealed.rs        [session-sealed] SealedSession middleware, WorkosGuard (RequestGuard), cookie + key rotation ⟲ Q13, Q14, Q16
├─ routes/
│  ├─ mod.rs           register(&mut Routing, &WorkosConfig); handler paths are public (url::route(login, ()))
│  ├─ login.rs         GET  {prefix}/login: PKCE + state, redirect to AuthKit
│  ├─ callback.rs      GET  {prefix}/callback: state check, code exchange, store sync, login, events
│  ├─ logout.rs        POST {prefix}/logout: local logout + WorkOS logout URL                                  ⟲ Q17
│  └─ account.rs       [v0.2, private stub in 0.1] email change, delete account (PHP parity); password reset moved to `signin` (C5)
├─ store/
│  ├─ mod.rs           UserStore trait, Users<S> (the one UserProvider impl), WorkosUser, Profile
│  ├─ memory.rs        [store-memory] MemoryStore: RwLock<HashMap>, seedable
│  ├─ workos.rs        [store-workos] WorkosApiStore: laravel cache + user_management().get_user on a miss
│  ├─ db.rs            [store-db] DbStore: db::query! over `users` (workos_id column) + migration
│  └─ model.rs         [store-model] ModelStore<M: WorkosModel>: the app's Active Record model
├─ webhooks/           [webhooks]                                                                                ⟲ Q8–Q12
│  ├─ mod.rs           route handler (raw body), WebhookVerifier wrapper, apply pipeline
│  ├─ sync.rs          Sync::apply(event) → store.apply(..); dedupe + updated_at guard                           ⟲ Q10
│  ├─ events.rs        typed events (UserCreated, UserUpdated, …) + generic WorkosEvent                         ⟲ Q11
│  └─ poller.rs        Events API poller schedule task + cursor                                                  ⟲ Q8
├─ fga.rs              [fga, v0.4] Member::check(action, resource) via authorization().check                   ⟲ Q7
├─ console.rs          `workos:cookie-password` (64-hex generator, sealed), `workos:sync-events` (poller, once)
└─ testing/            [testing]
   ├─ mod.rs           re-exports, TestWorkos facade
   ├─ keys.rs          fixed RSA keypair (PEM) + JWKS JSON (include_str!)
   ├─ mint.rs          TokenBuilder: RS256 access tokens that pass the SDK's checks
   ├─ fake.rs          FakeWorkos: HttpTransport that serves JWKS / authenticate / users / events in-process
   └─ acting.rs        MemberBuilder, ActingAsMember for TestRequest, sealed_cookie_for(..), session_with_tokens(..)
```

### 1.3 What the app writes

**Bootstrap, recommended form (one line):**

```rust
use laravel::Application;
use laravel_workos::{WithWorkos, store::DbStore};

pub fn app() -> Application {
    Application::configure()
        .with_workos::<DbStore>()          // provider + the with_auth call the package can't make (L1)
        .with_routing(|routing| { /* app routes */ })
        .create()
}
```

**The same thing in two explicit lines** (what `with_workos` expands to):

```rust
Application::configure()
    .with_providers(|p| { p.add(laravel_workos::WorkosServiceProvider::<DbStore>::new()); })
    .with_auth(|auth, config| laravel_workos::auth::<DbStore>(auth, config))
```

- This is safe to combine with the app's own `with_auth`, because builder registrations accumulate (`lr/src/foundation/mod.rs:917-919`).
- But the app must not register a second `auth.session::<..>()`, because that panics (`http/src/auth/mod.rs:526-532`).

**Sketch of the extension trait:**

```rust
pub trait WithWorkos: Sized {
    /// session-laravel: our provider + session guard over `Users<S>` + login-page mark.
    #[cfg(feature = "session-laravel")]
    fn with_workos<S: UserStore>(self) -> Self;
    /// session-sealed: our provider + login-page mark only (no session guard).
    #[cfg(feature = "session-sealed")]
    fn with_workos_sealed(self) -> Self;
}
impl WithWorkos for laravel::foundation::ApplicationBuilder { /* with_providers + with_auth */ }

pub fn auth<S: UserStore>(auth: &mut laravel::auth::AuthConfig, config: &laravel::config::Config) {
    auth.session::<Users<S>>();
    let cfg = config.section::<WorkosConfig>();
    if cfg.routes.enabled && cfg.routes.mark_login_page {
        // L7: hidden-but-public API; keeps the mark and the route under one switch
        auth.__page(laravel::auth::__PageKind::Login, routes::login, concat!(file!(), ":", line!()));
    }
}
```

**`.env`:**

```dotenv
WORKOS_CLIENT_ID=client_…
WORKOS_API_KEY=sk_…
WORKOS_REDIRECT_URL=https://app.test/workos/callback
# optional
WORKOS_PREFIX=/workos               # route prefix; WORKOS_ROUTES=false turns all routes off
WORKOS_HOME=/dashboard              # where the callback lands without a previous URL
WORKOS_WEBHOOK_SECRET=…             # [webhooks]
WORKOS_COOKIE_PASSWORD=<64 hex>     # [session-sealed]; WORKOS_COOKIE_PREVIOUS_PASSWORDS=a,b   ⟲ Q16
```

**Routes the app gets** (prefix from config; every handler is `pub`, so the app can write `url::route(laravel_workos::routes::login, ())`):

| Method | Path | Group | Handler | Milestone |
| --- | --- | --- | --- | --- |
| GET | `/workos/login` | web (laravel) / none (sealed) | `routes::login`, marked as the login page | v0.1 |
| GET | `/workos/callback` | same | `routes::callback` | v0.1 |
| POST | `/workos/logout` | same | `routes::logout` | v0.1 |
| POST | `/webhooks/workos` | **no group** (`routing().routes`) | `webhooks::handle` | v0.2 |
| POST | `/workos/account/{email,email/confirm,delete}` | web | `routes::account::*` | v0.2 |

**Handlers and policies (session-laravel):**

```rust
use laravel::auth::{Authenticate, Authenticated, policy};
use laravel_workos::{Member, store::DbUser as User};

#[policy]
impl ProjectPolicy {
    fn before(m: &Member<User>) -> Option<bool> { m.has_role("admin").then_some(true) }
    pub fn update(m: &Member<User>, p: &Project) -> bool {
        m.in_org(&p.org_id) && m.can_do("projects:update")
    }
}

async fn edit(m: Member<User>, project: Project, request: Request) -> laravel::Result<View> { // Request is FromRequest: last
    request.authorize::<Member<User>, _, _>(ProjectPolicy::update, &project).await?;
    // m.email (Deref to User), m.organization(), m.role(), m.roles(), m.permissions()
}

async fn landing(m: Option<Member<User>>) -> String { /* public page, works for guests */ }

routing.web(|r| {
    r.middleware(Authenticate).group(|r| {
        r.get("/dashboard", dashboard);
        r.get("/projects/{p}/edit", edit); // each policy decides what a missing org means (Q6)
    });
});
```

> ⟲ **If claims delivery (Q3) is not the `Member<U>` wrapper:**
> - **B:** policies take `(&User, (&T, &Membership))`. `member.rs` becomes a `Membership` extractor, and `abilities.rs` changes signature.
> - **C:** `#[workos(claims)]` field plus a derive. This needs the macros crate, and the middleware patches the loaded user.
> - **D:** a context-local `laravel_workos::membership()`, built on `context::add_hidden`/`get_hidden`. There is no `Member` type, and policies outside a request see `None`.
>
> Every testing helper that builds a `Member` changes too.

### 1.4 Core types (sketch signatures)

```rust
// claims.rs: decoded from an access token that verify.rs has already verified
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct Claims {
    pub sub: String, pub sid: String,
    pub org_id: Option<String>, pub role: Option<String>,
    #[serde(default)] pub roles: Vec<String>,          // not in SessionState: read from the payload
    #[serde(default)] pub permissions: Vec<String>,
    #[serde(default)] pub entitlements: Vec<String>,
    #[serde(default)] pub feature_flags: Vec<String>,
    pub exp: i64,
    pub impersonator: Option<Impersonator>,
}

// member.rs
#[derive(Clone, Debug)]
pub struct Member<U> { user: U, claims: Arc<Claims> }
impl<U: Authenticatable> Authenticatable for Member<U> {
    type Id = U::Id;
    fn auth_id(&self) -> U::Id { self.user.auth_id() }
    fn auth_password(&self) -> Option<&PasswordHash> { None }
    fn remember_token(&self) -> Option<&str> { None }
}
impl<U> Deref for Member<U> { type Target = U; /* … */ }
impl<U> Member<U> {
    pub fn user(&self) -> &U;   pub fn claims(&self) -> &Claims;
    pub fn organization(&self) -> Option<&str>;        // ⟲ Q6: non-optional if "require an org at login"
    pub fn in_org(&self, org: &str) -> bool;
    pub fn role(&self) -> Option<&str>;  pub fn roles(&self) -> &[String];
    pub fn has_role(&self, role: &str) -> bool;        // role == r || roles.contains(r)
    pub fn can_do(&self, permission: &str) -> bool;    // false without an org (Q6-A)
    pub fn session_id(&self) -> &str;  pub fn impersonator(&self) -> Option<&Impersonator>;
}
// Extractors: FromRequestParts (401/redirect when absent) + OptionalFromRequestParts (axum 0.8).
// As built: they read `Auth::<Member<U>>::of(parts)` (L8), which sees the `RequestUser<Member<U>>`
// that the session middleware inserts, or one preset by the framework's `acting_as(&member)`.
// There is no `CurrentMember<U>` extension (U0 follow-up). Err (no guard for Member<U>) is a guest.

// store/mod.rs
pub struct Profile { pub workos_id: String, pub email: String, pub email_verified: bool,
                     pub first_name: Option<String>, pub last_name: Option<String>,
                     pub avatar_url: Option<String>, pub updated_at: String }   // from workos::User (String timestamps)

pub trait UserStore: Send + Sync + Sized + 'static {
    type User: Authenticatable + Clone;
    fn build(container: &Container) -> impl Future<Output = laravel::Result<Self>> + Send; // singleton factory
    fn find(&self, id: &<Self::User as Authenticatable>::Id) -> impl Future<Output = laravel::Result<Option<Self::User>>> + Send;
    fn find_by_workos_id(&self, workos_id: &str) -> impl Future<Output = laravel::Result<Option<Self::User>>> + Send;
    /// Callback path: find, else create (+ UserRegistered), else update. Returns the local user.
    fn sync(&self, profile: &Profile) -> impl Future<Output = laravel::Result<Synced<Self::User>>> + Send;
    /// Webhook path (v0.2): apply one already-verified change; must honour the updated_at guard (Q10).
    fn apply(&self, change: &StoreChange) -> impl Future<Output = laravel::Result<()>> + Send { async { Ok(()) } }
}

/// The single `laravel::auth::UserProvider` impl, so each store skips the password/remember boilerplate.
pub struct Users<S: UserStore>(Arc<S>);
impl<S: UserStore> UserProvider for Users<S> {
    type User = S::User;
    // find → store.find; find_for_login → store.find_by_email-or-None; update_password → Ok(())
    // update_remember_token → Ok(())  (Auth::logout calls it; probe test 5/6 shows a no-op is fine)
}

/// The crate's own user type for store-memory / store-workos (and the sealed mode's profile).
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct WorkosUser { pub id: String /* WorkOS user id */, pub email: String, pub name: Option<String>,
                        pub avatar_url: Option<String>, pub email_verified: bool }
```

| Store (feature) | `S::User` | `Id` | Lookup per request | Notes |
| --- | --- | --- | --- | --- |
| `MemoryStore` (store-memory) | `WorkosUser` | `String` | map read | Seedable, for tests, previews and agent sandboxes. |
| `WorkosApiStore` (store-workos) | `WorkosUser` | `String` | `cache::remember("workos:user:{id}", ttl)`; API only on a miss | Must never call the API on every request: `find` runs on each request (`http/src/auth/guard.rs:650-688`). |
| `DbStore` (store-db) | `DbUser { id: i64, workos_id, name, email, avatar, email_verified_at }` | `i64` | one `db::query!` | Same schema as the PHP package (`workos_id`, `avatar`). Ships a migration. The table name is the literal `users`; a configurable name needs `AssertSqlSafe`. |
| `ModelStore<M>` (store-model, built) | app's `M: WorkosModel` | `M::Key` | `__query::<M>()` by key / `workos_id` | `M` needs `password`/`remember_token` fields (L15). As built: `WorkosModel { workos_id() -> Option<&str>; async create_from_profile(p) -> M; async update_from_profile(&mut self, p); async find_existing(p) -> Option<M> (default None); async link(&mut self, p) }`; existing apps keep their own `model::Users<M>` guard and add only the provider. |

### 1.5 Request flows

**Login (both modes):**

1. `GET /workos/login` builds `pkce_authorization_url` with `provider = "authkit"` and an opaque state.
2. It stashes `{state, code_verifier, previous_url}`:
   - session-laravel: in the Laravel session.
   - sealed: in a `wos-pending` cookie sealed with `workos::session::seal`, path set to the callback.
3. It redirects to AuthKit (or returns an Inertia location).
4. `GET /workos/callback` compares the state in constant time and checks that `previous_url` is same-origin. PHP doesn't do that check.
5. It calls `pkce_code_exchange` and passes the `ip_address`/`user_agent` (used by WorkOS Radar).
6. **session-laravel:** `store.sync(profile)`, then `Auth<S::User>::login(&user)`, which regenerates the session. Then `TokenSet` (access, refresh, impersonator) goes into the session under `workos`, and `SignedIn` is dispatched.
7. **sealed:** `seal_session(&SessionData { access, refresh, user: Some(slim user), impersonator })`, then the `wos-session` cookie is set (⟲ Q14), then `SignedIn`.
8. It redirects to `previous_url` or `WORKOS_HOME`.

**Every web request (session-laravel), via `WorkosSession<S>`, appended to the `web` group after `StartSession`:**

1. **No `workos` tokens in the session:** pass through (guest or non-WorkOS user).
2. **`verify.rs`:** seal `{access, refresh, user: None, impersonator}` with a **per-process random 64-hex key**, then call `SessionManager::authenticate()`. This reuses every SDK check (RS256, kid, `sid`, `auth_time`, `sub_type`, impersonator match) and the client's JWKS cache.
   - Then base64-decode the verified payload into `Claims` to get `roles`/`feature_flags`.

   > ⟲ **If the permission source (Q4) is "token + cached membership":** after verifying, `session/laravel.rs` fills roles/permissions from a `get_organization_membership` cache cleared by the `organization_membership.updated` webhook. That adds a role-to-permission lookup and moves the feature after v0.2 (it needs W1–W2).
   > **If it is "API every request":** the same call runs uncached on each request, and `Member::check` goes to `authorization().check`. The verifier stays either way.

3. **`needs_refresh`:** `refresh.rs` single-flight per `sid`. The loser reuses the winner's new `TokenSet` (kept for 30 s), so rotation never makes it lose with `invalid_grant`.
   - It writes the tokens back to the session and dispatches `SessionRefreshed`.
4. **Failure policy (as built, Q15 = PHP behaviour):**
   - Any verify failure a refresh could fix (expired, a bad signature, an unknown `kid`, a JWKS outage) gets one refresh, like PHP's `ensureAccessTokenIsValid`.
   - A failed refresh (`invalid_grant`, a WorkOS error **or outage**) logs out: `logout_user` (the `Auth::of` round trip, L8), dispatch `SessionInvalidated`, redirect to `/` (401 for JSON). There is no 503 branch.
   - Final rejections (impersonator mismatch, agent/widget token) log out without a refresh.
5. **On success:** load the session user via `request.user::<S::User>()`, and insert `Member<S::User>` via `laravel_http::auth::RequestUser::insert` (the exact-pin escape hatch, probe test 8), so `Auth<Member<U>>`/`request.authorize::<Member<U>,..>` work. A guest authorizing against `Member<U>` gets 403, not the framework's 500.
6. **Already preset** (a test's `acting_as(member)`): do nothing.

> ⟲ **Q15 answered "like PHP":** the 503 branch is dropped (as built above). Refresh-early was not chosen.

**Every request (sealed, v0.3), via `SealedSession`, appended globally:**

1. Read `wos-session`. Try the current password, then each previous password (⟲ Q16). Re-seal under the current one.
2. `authenticate()`, then refresh on `session_expired` (single-flight per `sid`), and set the re-sealed cookie on the **response** (`Response::with_cookie`), because `QueuedCookies` is private (L12).
3. Store the verified state in a request extension. Routes use `Authenticate::via::<WorkosGuard>()`, whose `user()` returns `Member<WorkosUser>` from that extension. No lookup and no session store.

**Logout (Q17-A):**

1. Read `sid` from the verified token. The SDK's `logout_url` accepts an expired-but-verified token (`wos/src/helpers/session.rs:378`).
2. Log out locally:
   - laravel: read the tokens **before** `Auth::logout()`, because the logout invalidates the session.
   - sealed: expire the cookie.
3. Dispatch `SignedOut`, then redirect to `get_logout_url { session_id, return_to }`.

> ⟲ **If logout (Q17) is "revoke via API":** call `revoke_session(sid)` and redirect locally.
> **If it is "clear only":** no WorkOS call.

**Organization switch (Q5-A, not built: Q5 answered "no switching in v1"):** `POST /workos/organization {organization_id}` refreshes with `organization_id` (`AuthenticateWithRefreshTokenParams.organization_id`, or `SessionRefreshOptions` when sealed), stores the new tokens, dispatches `OrganizationSwitched`, and redirects back.

> ⟲ **If org switching (Q5) is "org from the URL":** replace the route with an `OrgFromRoute` middleware that compares `{org}` to `org_id` and refreshes on a mismatch.
> **If it is "no switching":** drop `routes/organization.rs` and unit U8b.

**Org missing (Q6-A, not built: Q6 answered "each policy decides"):** `Member::organization()` is an `Option`. `RequireOrganization` redirects browsers to `/workos/login?organization_selection=1` and returns 403 to JSON requests.

> ⟲ **If missing-org handling (Q6) is "let each policy decide":** no middleware.
> **If it is "require an org at login":** the callback rejects a response without `organization_id`, and `organization()` returns `&str`.

### 1.6 Framework gaps and how the plan handles each

| Gap (findings id) | Handling in v0.1 | Removed by upstream PR |
| --- | --- | --- |
| `Registrar.auth` is private (L1) | `with_workos::<S>()` extension trait, or the explicit `with_auth(|a, c| laravel_workos::auth::<S>(a, c))` line. Documented as the only setup line beyond `.env`. | FW-1 |
| Setting the request user (L2) | `laravel_http = { package = "laravel-rust-http", version = "=0.2.0", default-features = false }` and `RequestUser::insert`, proven by probe test 8. Sealed mode doesn't need it (Q13-A uses `Authenticate::via`). `Option<Member<U>>` reads `Auth::of`; a missing guard maps to `None`. | FW-2 |
| One login-page mark (L7, pages) | **No static `#[auth::page]` in the crate.** `auth()` calls `__page(Login, routes::login, ..)` only when `routes.enabled && routes.mark_login_page`. Apps with their own login page set `WORKOS_MARK_LOGIN_PAGE=false`, which avoids the startup conflict and the "marked page without a route" refusal. | FW-3 |
| `EncryptCookies::except` is replace-only (L11) | Only sealed mode (v0.3) has a cookie to exclude. The provider does `middleware().replace(EncryptCookies::except(["wos-session", "wos-pending"]))`. Apps that set their own except-list use `laravel_workos::sealed::encrypt_cookies_except([...])`, which appends ours. Alternatively, sealed-only apps keep their pages outside `web`. ⟲ Q16 | FW-4 |
| HTTP client panics outside an app context | `LaravelTransport::execute` checks `laravel::context::Context::current()` first. If there is none, it returns `TransportError::other(OutsideApplication)`, and docs point to `laravel::task::spawn`. Tests use `testing::FakeWorkos`, which needs no context. | FW-9 (optional) |
| One session guard per app (L9) | The guard's user type is the store's user. Apps with existing password users keep their own guard and add only `WorkosServiceProvider::<ModelStore<User>>` (W5); the provider fails at boot when no guard logs in the store's user, and `with_workos` panics with that setup when the app already has a guard. | FW-12 (introspection) |
| No auth events (L14) | `events.rs` defines `SignedIn`, `SignedOut`, `SessionRefreshed`, `SessionInvalidated` and `UserRegistered`. | FW-6 |
| Cookie-driver session size | In session-laravel, a boot-time `tracing::warn!` fires when `SESSION_DRIVER=cookie`. The tokens alone are about 1.5–2.5 KB. The docs recommend the file, database or redis driver. | n/a |
| `ErasedRequestUser` overwritten by `Member<U>` | Our `RequestUser::insert` replaces the erased entry (used by `Throttle` per-user keys and `current_password`), and the id stays the same, so the effect is low. An integration test pins this behaviour. | FW-2 |

---

## 2. Cargo features

### 2.1 Feature table

| Feature | Enables | Extra deps / laravel features | Default |
| --- | --- | --- | --- |
| `session-laravel` | `WorkosSession`, session guard via `Users<S>`, `with_workos::<S>()` | — | **yes** |
| `session-sealed` | `SealedSession`, `WorkosGuard`, cookie rotation, `with_workos_sealed()`, `workos:cookie-password` | — | no (v0.3) |
| `store-memory` | `MemoryStore` | — | no |
| `store-workos` | `WorkosApiStore` | — (uses `laravel::cache`; the app picks the cache driver) | **yes** |
| `store-db` | `DbStore` + migration | `laravel-rust/database` (**needs a driver**, see 2.3) | no |
| `store-model` | `ModelStore<M>`, `WorkosModel` | `laravel-rust/database` (+ driver) | no (v0.2) |
| `sqlite` / `postgres` / `mysql` | convenience passthroughs | `laravel-rust/database-sqlite` / `-postgres` / `-mysql` | no |
| `webhooks` | `/webhooks/workos`, `Sync`, typed events, poller | — ⟲ Q12 | no (v0.2) |
| `fga` | `Member::check(..)` via `authorization().check` | — ⟲ Q7 | no (v0.4) |
| `macros` | `#[derive(WorkosPermission)]` | `laravel-rust-workos-macros` ⟲ Q7-C | no (only if Q7-C) |
| `testing` | `laravel_workos::testing` | `store-memory`, `jsonwebtoken =10.3.0` (minting only) | no |
| *(TLS)* | **none.** All HTTP goes through `laravel::http::client` (reqwest 0.13, rustls + ring, owned by laravel-rust-client) | — | — |

**Defaults: `["session-laravel", "store-workos"]`.** This works with no database and no extra secrets. Apps with a database add `store-db` + a driver and write `with_workos::<DbStore>()`.

> ⟲ **If webhook gating (Q12) is not "a webhooks feature for every store":**
> - **B:** add `compile_error!` when `webhooks` is on without `store-db`/`store-model`.
> - **C:** remove the feature. The route mounts when `WORKOS_WEBHOOK_SECRET` is set, and the HMAC and sync code is always compiled.

### 2.2 Valid combinations and guards

Features are **additive**. Under `cargo test`, Cargo merges an app's normal and dev features (for example `store-db` + `testing` → `store-memory`). `--all-features` and `cargo hack` must also build. So the crate **never** rejects "two stores" or "both session modes": each store is a separate type, and the app picks one by naming it. Both session modes compiled together is fine; the app picks one with `with_workos` or `with_workos_sealed` (registering both at runtime returns a boot error).

Only real holes get guards:

```rust
#[cfg(not(any(feature = "session-laravel", feature = "session-sealed")))]
compile_error!("laravel-rust-workos: enable `session-laravel` (default) or `session-sealed`.");

#[cfg(all(feature = "session-laravel",
          not(any(feature = "store-memory", feature = "store-workos", feature = "store-db", feature = "store-model"))))]
compile_error!("laravel-rust-workos: `session-laravel` needs a user store: enable `store-workos` (default), \
                `store-db`, `store-model` or `store-memory`.");
```

- **Not guardable: "store-db without a database driver".** A crate can't `cfg` on a dependency's features.
  - The failure is laravel's own `compile_error!`, or the earlier E0004 in `laravel-rust-database` (L16, probe).
  - The README feature table says "add `laravel-rust/database-<driver>` or our `sqlite`/`postgres`/`mysql`".
- **`webhooks` with no store** (sealed-only apps) is valid: it fires events only.

### 2.3 CI and docs.rs builds

```toml
[package.metadata.docs.rs]
features = ["session-laravel", "session-sealed", "store-memory", "store-workos", "store-db", "store-model",
            "sqlite", "webhooks", "testing"]
rustdoc-args = ["--cfg", "docsrs"]
```

Items carry `#[cfg_attr(docsrs, doc(cfg(feature = "…")))]`. Use an explicit list, not `all-features`, because whether all three DB drivers can coexist in laravel-rust is **unverified**.

CI (`.github/workflows/ci.yml`; `cargo xtask matrix` runs the same rows locally):

| Job | Command |
| --- | --- |
| fmt / clippy | `cargo fmt --check`; `cargo clippy --features <docs.rs list> -- -D warnings` |
| feature powerset | `cargo hack check --feature-powerset --depth 2 --at-least-one-of session-laravel,session-sealed --at-least-one-of store-memory,store-workos,store-db,store-model --features sqlite --exclude-features sqlite,postgres,mysql,macros` (sqlite held on, not varied; verify `cargo hack` accepts a feature in both lists, else set it via `--features` only) |
| sealed-only row | `cargo check --no-default-features --features session-sealed` (valid with no store, so the store filter above skips it) |
| guards fire | `! cargo check --no-default-features` and `! cargo check --no-default-features --features session-laravel` (each must fail with our message) |
| tests, matrix | (a) default + `testing`; (b) `session-laravel,store-memory,testing`; (c) `store-db,sqlite,testing,webhooks`; (d) `store-model,sqlite,testing,webhooks`; (e) `session-sealed,testing,webhooks`; (f) docs.rs list |
| real databases | weekly, plus on `store-db`/`store-model` changes: rows (c)/(d) with `postgres` and `mysql` service containers |
| MSRV | `cargo +1.99 check --features <docs.rs list>` |
| dependency shape | `cargo tree -i reqwest@0.12` **must fail** (one reqwest); `cargo tree -d` diff is reviewed |
| docs | `RUSTDOCFLAGS="--cfg docsrs -D warnings" cargo +nightly doc --no-deps --features <docs.rs list>` |
| example app | `cargo test -p demo` (full login → policy → logout against `FakeWorkos`) |

Runners need cmake and a C compiler for `aws-lc-rs` (ubuntu-latest has both).

### 2.4 Dependency pins

```toml
[dependencies]
laravel-rust = { version = "=0.2.0", default-features = false }
laravel_http = { package = "laravel-rust-http", version = "=0.2.0", default-features = false } # RequestUser::insert (L2)
workos       = { version = "=3.7.0", default-features = false }   # no reqwest 0.12; our LaravelTransport
async-trait  = "0.1"      # HttpTransport is #[async_trait]
http = "1"; bytes = "1"; url = "2.5"
serde = { version = "1", features = ["derive"] }; serde_json = "1"
base64 = "0.22"           # decode the verified payload (roles, feature_flags)
thiserror = "2"
tokio = { version = "1", features = ["sync"] }  # single-flight refresh
tracing = "0.1"
jsonwebtoken = { version = "=10.3.0", default-features = false, features = ["aws_lc_rs"], optional = true } # `testing` only

[features]
testing = ["store-memory", "dep:jsonwebtoken"]
```

- **The `laravel-rust =0.2.0` exact pin follows from `laravel-rust-http =0.2.0`.** The framework pins its subcrates with `=`, so a `0.2.1` of one moves all of them.
  - Every framework patch release therefore needs a release of this crate.
  - A weekly CI job tries `cargo update -p laravel-rust --precise <latest>` and opens an issue on failure.
- **`workos =3.7.0`:** the API is generated from OpenAPI and moves fast. Re-export the WorkOS types we expose (`laravel_workos::workos`), so bumping it is a single edit.
- **`jsonwebtoken =10.3.0`** is the same copy workos already pins (Cargo can't hold two 10.x). It is used only to *mint* test tokens.
  - ⟲ **If the cookie key (Q16) is "APP_KEY only",** or the re-seal verifier proves unworkable: our own verifier moves `jsonwebtoken` into the core dependencies (see `findings-workos.md` §0.2 option b). It must check `iss` and `client_id` too.

---

## 3. Testing strategy

### 3.1 The kit we ship (`testing` feature)

| Piece | What it does | Built from |
| --- | --- | --- |
| `testing::keys` | A fixed 2048-bit RSA keypair (PEM in `tests/fixtures`, `include_str!`) and its precomputed JWKS (`kid = "test-key"`, `kty = RSA`). There's no key generation at test time. | — |
| `testing::mint::TokenBuilder` | Mints RS256 access tokens with `jsonwebtoken` that pass every SDK check: a `kid`, `exp`, `sub`, a non-empty `sid`, `auth_time`, no `sub_type`, `sub_profile` absent or `"user"` (`findings-workos.md` §5.8). It has setters for org, role, roles, permissions, impersonator, and `expired()`. The SDK has no clock hook, so `expired()` mints a past `exp`. | `wos/src/helpers/session.rs:225-282` |
| `testing::FakeWorkos` | An in-process `HttpTransport` with a route table that records every request. It needs **no app context**, so unit tests run on plain tokio. It serves:<br>• `GET /sso/jwks/{client}`<br>• `POST /user_management/authenticate` (`authorization_code` and `refresh_token` grants; per-test scripted outcomes: ok / rotated / `invalid_grant` / 500)<br>• `GET`/`DELETE /user_management/users/{id}`<br>• `GET /events`<br>• `POST /user_management/sessions/revoke` | `wos/src/transport.rs:127-137`; `ClientBuilder::transport` |
| `client::fake()` path | Kept for app-level tests: `LaravelTransport` goes through `laravel::http::client`, so `client::fake().with("api.workos.com/*", ..)` intercepts SDK calls (probe `pkg-workos` test 1). | probe |
| `TestWorkos` facade | `TestWorkos::install(&app)` swaps the `Workos` singleton to `FakeWorkos`. It offers `.user(profile)`, `.next_refresh(Outcome)` and `.assert_called(path)`. | — |
| Acting helpers | `MemberBuilder::new(user).org("org_1").role("admin").permissions([..]).build()`<br>Plain `app.get(..).acting_as(&member)` works through the extractor's `Auth::of` fallback (there is no `TestRequest` extensions hook)<br>`session_with_tokens(&tokens)` for the full middleware path<br>`sealed_cookie_for(&member)` (v0.3) | `lr/src/testing/request.rs:384` (`acting_as`) |
| `MemoryStore` | Seed users with no database. | probe `MemoryUsers` |
| `WebhookBuilder` | Signs a body with `compute_webhook_signature`, using a millisecond `t`, and returns the header. | `wos webhook_verification.rs:80` |

### 3.2 Test layers

1. **Unit tests** (no app):
   - claims decoding, `Member` predicates, the config validator (64-hex check), error/reason mapping
   - the verifier against minted tokens (valid, expired, wrong kid, `sub_type` agent, impersonator mismatch)
   - single-flight refresh with N concurrent callers producing exactly one refresh call
2. **Integration tests** (`#[laravel::test(app = ..)]`, one file per flow):
   - `login_flow.rs`: login redirect, state mismatch (403), callback, session holds the tokens, `SignedIn` fired (`event::fake()`)
   - `session_middleware.rs`: refresh on expiry, rotation race, revoked → logged out, outage → logged out (Q15, PHP)
   - `policies.rs`: `Member` in `#[policy]`, `before`, the abilities, missing-org denial, `Option<Member>` on a guest page
   - `logout.rs`, plus one file per store (`db_store.rs` runs migrations on sqlite)
   - `webhooks.rs` (v0.2): bad signature 400, replay deduped, out-of-order guarded, typed and generic events
   - `sealed.rs` (v0.3): cookie round trip, rotation via previous passwords, cookie ≤ 4096 B with 30 permissions (Q14)
3. **Example app** (`examples/demo`): the end-to-end path a user copies. It is tested in CI against `FakeWorkos`.
4. **Manual smoke** (a release checklist, not CI): the demo against a real WorkOS staging environment. It needs `WORKOS_API_KEY`/`CLIENT_ID`, requested from the user through `ghostex secret request` when the time comes.

---

## 4. Build plan

Effort is in agent-hours (one agent, including tests). 🌿 means the unit runs in its own git worktree, in parallel with the others in its wave. Each unit lands as one PR into `main`.

### Milestone 0: contracts (serial, ~3 h)

| Unit | Scope | Depends | Acceptance | Effort |
| --- | --- | --- | --- | --- |
| **U0 spike: type story** ✅ | A throwaway crate under `scratchpad/spike`, extending probe/pkg, that settles the `Member<U>` design. It must prove:<br>(1) the session guard on `User`, with our middleware inserting `RequestUser<Member<User>>`<br>(2) `request.authorize::<Member<User>,..>` works with a `#[policy]` on `&Member<User>`<br>(3) `Auth<User>::logout` still works on that route<br>(4) the `Option<Member<User>>` extractor for guests on web and api routes<br>(5) `acting_as(&member)` presets skip the middleware, and the `Member<U>` extractor sees them through the `Auth::of` fallback<br>(6) an ephemeral-key re-seal + `authenticate()` verifies a minted token, and an impersonated token passes | — | `cargo test` in the spike; a written yes/no per point. Any "no" goes back to the user before U1 lands. | 1.5 h |
| **U1 scaffold + contracts** ✅ 🌿 (in parallel with U0, merged after it) | The repo layout from §1.1: `Cargo.toml` with every feature and pin from §2, the guards, and every module from §1.2 as compiling stubs with the **real public signatures** from §1.3–1.4, including the `testing` API (stubs). Also `config.rs` and `error.rs` complete, `LaravelTransport` lifted from `probe/pkg-workos` with the context guard, and the CI workflow with the matrix. | — | `cargo hack` row passes; guard jobs fail as intended; both probe transport tests ported (the out-of-context test now expects `Err`, not a panic); `cargo doc` builds. | 1.5 h |

Everything after M0 codes against the U1 stubs, so the parallel units can't invent clashing types.

### Milestone v0.1: "AuthKit login works" (~20 h, up to 5 parallel)

| Unit | Scope | Depends | Acceptance | Effort |
| --- | --- | --- | --- | --- |
| **U2 testing kit** ✅ 🌿 | `keys`, `mint`, `FakeWorkos`, `TestWorkos`, `MemberBuilder`, `acting_as_member` | U1 | Minted tokens verify through `SessionManager::authenticate` with `FakeWorkos` serving JWKS; fake records requests; no app context needed | 2.5 h |
| **U3 client + verifier** ✅ 🌿 | `Workos` service (client + one `JwksHelper`), `verify.rs`, `claims.rs`, reason mapping | U1 (tests use U2's API; land after U2 or vendor a local mint) | Valid, expired (`needs_refresh`), bad kid, agent token and impersonator cases; `roles` read from the payload; JWKS fetched once across 100 verifications | 2 h |
| **U4 stores: memory + workos** ✅ 🌿 | `Users<S>` adapter, `MemoryStore`, `WorkosApiStore` (cache-backed) | U1 | `find` calls the API once per TTL (asserted on `FakeWorkos`); `sync` create/update paths; `UserRegistered` on create | 2 h |
| **U5 store-db** ✅ 🌿 | `DbStore`, `DbUser`, migration (`users.workos_id` unique, `avatar`), `sync` upsert | U1 | Row (c) passes on sqlite; postgres/mysql weekly rows pass | 2.5 h |
| **U6 login/callback/logout + auth()** ✅ | `routes/{login,callback,logout}`, `auth.rs` (session guard + conditional `__page`), `provider.rs`, `builder.rs` (`with_workos`), events | U2, U3, U4 | `login_flow.rs` and `logout.rs` green; a guest on an `Authenticate` route is redirected to `/workos/login`; `WORKOS_MARK_LOGIN_PAGE=false` + app's own page boots; `WORKOS_ROUTES=false` boots | 3 h |
| **U7 session middleware + refresh** ✅ | `session/laravel.rs`, `refresh.rs` (single-flight per refresh token, Q15 = PHP policy), `Member` insertion, guest `authorize` 500 → 403 | U3, U6 | `session_middleware.rs` green, incl. a 10-way concurrent refresh with exactly 1 refresh call, and a failed refresh (also during an outage) logging the user out | 3 h |
| **U8a roles base** ✅ 🌿 | `member.rs` predicates + extractors, `abilities.rs` (no `RequireOrganization`: Q6) | U1 (logic), U7 (integration tests) | `policies.rs` green | 1.5 h |
| ~~**U8b org switch**~~ ❌ dropped (Q5: no switching in v1) | ~~`routes/organization.rs`~~ | — | — | — |
| **U9 docs + demo + release prep** ✅ | README (setup, env vars, feature table, store and session notes, differences from PHP, compat table), `docs/UPSTREAM.md`, `examples/demo` (runnable, with a policy), CHANGELOG, narrow stub allows, `cargo publish --dry-run` | U6–U8a | Demo test green; docs.rs features build; dry-run OK | 2 h |

**Status per unit (2026-12-07):**

| Unit | Status |
| --- | --- |
| U0 | ✅ Done (`docs/research/spike-u0-results.md`); follow-ups in DECISIONS.md (no `CurrentMember`, Member presets on `Authenticate` routes, the logout round trip) |
| U1 | ✅ Merged (`770850f`) |
| U2 | ✅ Merged (`388c9c9`) |
| U3 | ✅ Merged (`9cb6e1e`) |
| U4 | ✅ Merged (`65d0d98`) |
| U5 | ✅ Merged (`d3fd39f`, `c4c07db`) |
| U6 | ✅ Merged (`1bcd5eb`) |
| U7 | ✅ Merged (`31c572b`): PHP refresh policy, no 503 branch, guest `authorize` → 403 |
| U8a | ✅ Merged (`090a90b`): no `RequireOrganization` (Q6) |
| U8b | ❌ Dropped for v0.1 (Q5: no org switching in v1) |
| U9 | ✅ This release prep |

**Order:**

1. Wave 1 (after M0): U2 · U3 · U4 · U5 · U8a, in parallel.
2. Wave 2: U6.
3. Wave 3: U7 + U5's integration follow-up.
4. Wave 4: U9 (U8b dropped).

**Critical path:** U1 → U2 → U3 → U6 → U7 → U9.

### Milestone v0.2: "keep users in sync" (~14 h)

**Status: W5 done (unreleased, see `docs/DECISIONS.md` "W5 store-model"); W1–W4, W6, W7 not started.** The webhook API is stubbed behind `webhooks` (it panics), including `ModelStore::apply`. `routes::account` is a private stub.

| Unit | Scope | Depends | Acceptance | Effort |
| --- | --- | --- | --- | --- |
| **W1 webhook route + verify** 🌿 | `POST /webhooks/workos` in `routes()` (no group), raw `String` body extractor (axum `FromRequest`, **verify**), `WorkOS-Signature`, 180 s tolerance, 400 on bad sig | v0.1 | Bad signature, stale `t` and body tampering are all rejected; CSRF and session middleware absent from the route | 1.5 h |
| **W2 sync + dedupe** 🌿 | `Sync::apply`, `UserStore::apply` for memory/workos/db, `cache::lock` on event id + done mark (3 days), `updated_at` guard, delete tombstone, `sync.delete` config ⟲ Q10 | W1 stub | Replay → one store write; late `user.updated` after a newer one → ignored; `user.created` for a never-seen user → no insert (default) | 3 h |
| **W3 typed events** 🌿 | `UserCreated/Updated/Deleted`, `OrganizationMembership*`, `Session*`, `Organization*`, plus the generic `WorkosEvent`; dispatched with `dispatch_background` after the store write ⟲ Q9, Q11 | W1 stub | `event::fake()` sees the typed event for synced kinds and `WorkosEvent` for the rest; a failing listener doesn't change the 200 | 2 h |
| **W4 Events API poller** | Schedule task `workos_sync_events` (opt-in), cursor in cache, `workos:sync-events` command ⟲ Q8 | W2 | Pages through `/events` from the cursor; shared `apply`; the dedupe makes a webhook+poller double delivery write once | 2 h |
| **W5 store-model** 🌿 ✅ | `ModelStore<M>`, `WorkosModel` (async create/update hooks, `find_existing` + `link`), the provider-only setup through the app's own guard, the boot guard check, docs for the `password`/`remember_token` columns (L15) | v0.1 | Row (d) passes (`tests/model_store.rs`), also on Postgres | 2.5 h |
| **W6 account passthroughs** 🌿 | Email change send/confirm, delete account (revoke session first), PHP parity. Password reset moved to the `signin` feature (`docs/design/custom-signin.md` C5) | v0.1 | One integration test each against `FakeWorkos` | 2 h |
| **W7 docs + release** | Webhook setup (tunnels for local dev), a dedupe note for multi-server (needs a shared cache) | W1–W6 | Dry-run OK | 1 h |

> ⟲ **If event source (Q8) is "webhook only":** drop W4.
> **If it is "poller only":** drop W1's route; W4 becomes the entry point.

> ⟲ **If failure handling (Q9) is "all inline":** dispatch with `.await` and turn listener errors into a 5xx.
> **If it is "queue a job":** W1 pushes a job, W2 runs in the worker, and the docs require a non-database queue for store-memory/workos apps.

> ⟲ **If dedupe (Q10) is "idempotent upserts only":** W2 loses the lock and mark (−1 h).
> **If it is "processed-events table":** W2 adds a migration, and webhooks become db/model-only.

> ⟲ **If event typing (Q11) is "generic only":** W3 shrinks to one type.
> **If it is "typed only":** unsynced kinds are dropped with a 200.

### Milestone v0.3: "stateless sealed sessions" (~10 h)

**Status: not started.** The public API is stubbed behind `session-sealed` (it panics in 0.1). S2's "outage → 503" follows Q15 now: an outage clears the cookie.

| Unit | Scope | Depends | Acceptance | Effort |
| --- | --- | --- | --- | --- |
| **S1 sealed core** 🌿 | `SealedSession` middleware, password list + re-seal (Q16), `WorkosGuard` → `Member<WorkosUser>` (Q13-A, Q14-B), metadata stripped before sealing | v0.1 | Round trip; rotation keeps users logged in; cookie ≤ 4096 B at 30 permissions; `Authenticate::via::<WorkosGuard>()` 401 for guests | 3 h |
| **S2 sealed refresh + failures** | Cookie re-set on the response, single-flight reuse from `refresh.rs`, Q15 policy | S1 | Expired → refreshed cookie on the response; revoked or outage → cookie cleared (Q15) | 2 h |
| **S3 sealed routes** 🌿 | Login with a `wos-pending` sealed cookie, callback, logout (Q17), `with_workos_sealed()`, EncryptCookies replace + `encrypt_cookies_except` helper | S1 stub | Full flow with no session middleware on the routes | 2.5 h |
| **S4 cookie-password command + validation** 🌿 | `workos:cookie-password`, boot error on a non-64-hex password | U1 | Command prints 64 hex; a bad config fails boot with a clear message | 0.5 h |
| **S5 testing + docs** | `sealed_cookie_for`, the sealed section of the demo, the README section | S1–S3 | `sealed.rs` green; row (e) green | 2 h |

> ⟲ **If sealed auth plumbing (Q13) is "insert RequestUser":** S1 inserts the user itself (optional auth on public pages via `Auth<Member<WorkosUser>>`); it relies on the same hidden API as session-laravel.
> **If it is "session guard over the cookie driver":** S1–S3 collapse into session-laravel + `SESSION_DRIVER=cookie`. That brings a lookup per request and a 4 KB shared cookie.

> ⟲ **If the sealed user type (Q14) is "claims-only":** seal `user: None`; `WorkosUser` has no email or name.
> **If it is "app maps SessionState":** add `trait FromSession`, and the guard becomes generic `WorkosGuard<U>`.

> ⟲ **If the cookie key (Q16) is "APP_KEY only":** there is no WorkOS seal, so we write our own verifier (`jsonwebtoken` in core, +3 h).
> **If it is "one password, no rotation":** drop the previous-password loop.

### Milestone v0.4: "fine-grained, and fewer workarounds" (scope after v0.3 feedback)

**Status: not started.**

- **F1 `fga`:** `Member::check(action, resource)` (async, inside policies) ⟲ Q7-B. 2 h.
- **F2 typed permissions:** a macros crate, `Member<U, P = String>` ⟲ Q7-C. 4 h.
- **F3 bearer-token API guard:** `Authenticate::via::<WorkosBearer>()` for SPA and mobile access tokens. It uses the verifier from U3; sealed page's out-of-scope note. 2 h.
- **F4 multi-instance refresh lock:** `cache::lock` + short-TTL result sharing across servers. 2 h.
- **F5 cleanups after upstream PRs land:** drop the `laravel_http` pin, `__page`, the EncryptCookies replace, and the re-seal verifier (see §5).

### 4.1 Rough totals

| Milestone | Agent-hours | Max parallel | Wall-clock (best) |
| --- | --- | --- | --- |
| M0 | 3 | 2 | 1.5 h |
| v0.1 | 20 | 5 | ~15 h on the critical path, ~9 h if U3/U6/U7 overlap via stubs |
| v0.2 | 14 | 4 | ~6 h |
| v0.3 | 10 | 3 | ~6 h |

---

## 5. Upstream PRs (ordered by value)

> **Superseded by [`docs/UPSTREAM.md`](UPSTREAM.md)**, which adds the items found while building v0.1 (guest `authorize` 500 → 403, `Request::parts()`, and others) and points at the code each PR would delete. The table below is the original plan.

### laravel/rust-framework

| # | PR | What it removes from our crate |
| --- | --- | --- |
| FW-1 | `Registrar::auth(&mut self) -> &mut AuthConfig` (one line, like `routing()`) | `WithWorkos`/the app's `with_auth` line: setup becomes `providers.add(..)` only |
| FW-2 | Public `Request::set_user<U>()` (or a stable `RequestUser::insert`), `Authenticate::via_optional::<G>()`, and a guest returning `Ok(None)` on no-session routes | The `laravel-rust-http =0.2.0` exact pin and our `CurrentMember` side-channel. Unlocks sealed Q13-B. |
| FW-3 | Public `AuthConfig::login_page(handler)` / `home_page(handler)` (stabilize `__page`) | Our use of `#[doc(hidden)]` `__page`/`__PageKind` |
| FW-4 | `EncryptCookies::also_except([..])` or a registrar hook | The replace-plus-helper dance in sealed mode |
| FW-5 | Public `cookie::queue(cookie)` | Lets `WorkosGuard` refresh the cookie without our middleware owning the response |
| FW-6 | Framework auth events (`Login`, `Logout`, `Authenticated`) | Our `SignedIn`/`SignedOut` become bridges or go away |
| FW-7 | `#[auth(no_password)]` / `#[auth(no_remember_token)]` on the derive | The dummy columns in `store-model` (L15) |
| FW-8 | Stabilize `UserProvider::ID_COLUMN` | The hidden `__id_column` override in `DbStore` for the `unique` ignore-user rule |
| FW-9 | A context-free HTTP client mode (or `client::try_current`) | Our context guard in `LaravelTransport` |
| FW-10 | `social::Tokens::raw()` + a JSON exchange option | Would enable an optional `social("workos")` driver bridge |

### workos/workos-rust

| # | PR | What it removes from our crate |
| --- | --- | --- |
| WO-1 | Public `verify_access_token` + `AccessTokenClaims` (with `roles`, `feature_flags`, `iss`, `client_id`, an `extra` map) | The ephemeral-key re-seal hack and our payload decoding; a clean bearer guard (F3) |
| WO-2 | Optional crypto backend: `ring` (aws-lc-rs behind a feature) | The `aws-lc-rs` C build (cmake) for every user |
| WO-3 | Several passwords for unsealing in `SessionManager` (rotation) | Our try-each-password loop (Q16) |
| WO-4 | A tagged webhook `Event` enum | Our `match event.as_str()` table in W3 |
| WO-5 | Injectable clock for `SessionManager` | `TokenBuilder::expired()` workaround in tests |
| WO-6 | `SessionState` with `Option` fields and a reason enum | Our string-to-enum mapping in `error.rs` |
| WO-7 | Per-resource Cargo features | Compile time (about 1,100 generated files today) |
| WO-8 | A reqwest 0.13 transport or feature | Nothing important; we keep `LaravelTransport` for `client::fake()` |

---

## 6. Risks and open decisions

| Topic | Risk | Plan |
| --- | --- | --- |
| **Crate name** (Q18) | `laravel-rust-*` is the official framework's crate prefix (`laravel-rust-http`, `-core`, …), so `laravel-rust-workos` can read as official, and Laravel may want the name for its own port of `laravel/workos` | Recommend keeping `laravel-rust-workos` (it matches the repo) with an unaffiliated notice at the top of the README and in `description`. Alternatives: `laravel-workos-rs`, or a Luna Labs prefix. Decide before the first `cargo publish` (names are permanent). |
| **aws-lc-rs C dependency** (Q19) | workos 3.7.0 hard-depends on aws-lc-rs: cmake + C compiler, slower builds, cross-compiling pain. Laravel's client docs steer apps away from it | Accept it for now and say so in the README; file WO-2. No workaround without forking workos. |
| **0.x API churn** (Q19) | `=0.2.0` laravel pins mean a release per framework patch; workos 3.x is regenerated often | Exact pins, re-export of the WorkOS types we expose, a weekly "latest upstream" CI job, and a compatibility table in the README |
| **Hidden framework APIs** | `RequestUser::insert`, `__page`, `Auth::of` can change in any 0.x release | Confine each to one function in our code, add a test that fails loudly, and file FW-2/FW-3 |
| **Ephemeral re-seal verifier** | Depends on `SessionManager::authenticate` internals (user `None`, impersonator equality) | U0 proves it, and U3 tests cover impersonation. Fallback: our own `jsonwebtoken` verifier (+3 h) |
| **Refresh races across servers** | Single-flight is per process in v0.1; two servers can still race on rotation | Documented, with sticky sessions recommended; F4 adds a cache lock |
| **Cookie sizes** | The session cookie driver plus tokens can pass 4 KB; sealed with many permissions too | Boot warning (laravel); a size test at 30 permissions (sealed) |
| **Webhook dedupe on a per-process cache** | A memory cache doesn't dedupe across servers | Documented: use the redis or database cache in production |
| **`db::query!` table names are literals** | A configurable table name needs `AssertSqlSafe` | v0.1 fixes `users`; configurability is a later enhancement |
| **Unverified assumptions** | Raw-body `String` extractor on our route; several DB drivers coexisting under one feature set; `OptionalFromRequestParts` for `Member` | Each is the first acceptance check of the unit that relies on it (W1, CI docs job, U8a) |

---

## 7. Decisions this plan makes without asking (say if you disagree)

- One crate, not a crates family (§1.1).
- Defaults are `session-laravel` + `store-workos`.
- No `compile_error!` for "two stores" or "both modes" (keeps features additive).
- The re-seal verifier, not our own JWT verifier (per Q4's recommendation). `jsonwebtoken` is for tests only.
- Q15 and Q17 apply to **session-laravel too**, not only to sealed mode. (As built, Q15 follows PHP: any failed refresh logs out.)
- Process-local single-flight refresh in v0.1.
- Route prefix `/workos`. The webhook route is outside every group.
- `store-model` and account passthroughs move to v0.2 so v0.1 ships sooner.

## 8. Answer-dependency map (Q3–Q17)

| Q | Topic | Recommended (planned) | Modules / units that change under another answer |
| --- | --- | --- | --- |
| Q3 | How claims reach policies | A. `Member<U>` wrapper | `member.rs`, `abilities.rs`, `session/*` insertion, testing `MemberBuilder`/`acting_as_member`; U0, U8a; C adds the macros crate |
| Q4 | Where permissions come from | A. Token only | `verify.rs`/`claims.rs` stay; B adds a membership cache (needs webhooks, so it moves after v0.2); C adds an API call per request in `session/laravel.rs` |
| Q5 | Org switching | A. Switch by refresh | `routes/organization.rs`, U8b; B adds `OrgFromRoute` middleware; C drops U8b |
| Q6 | No org / bad claims | A. Optional org + `RequireOrganization` | `middleware.rs`, `Member::organization()` type, callback check in U6 |
| Q7 | v1 permission scope (multi-pick) | A. String checks | B → F1 (`fga`); C → F2 + macros crate + workspace member |
| Q8 | Event source | B. Webhook + poller | W1/W4 kept or dropped |
| Q9 | When work runs / failure status | B. Sync inline, events in background | W1–W3 dispatch path; C needs a queue job + worker docs |
| Q10 | Duplicates / ordering | B. Cache dedupe + `updated_at` guard | W2; C adds a migration and limits webhooks to db/model |
| Q11 | Event typing | B. Typed + generic fallback | W3 size and public API |
| Q12 | Feature gating / stores | A. `webhooks` feature, every store | §2 table, guards, `UserStore::apply` impls |
| Q13 | Sealed plumbing | A. `RequestGuard` + our middleware | S1; B uses the hidden `RequestUser::insert`; C folds sealed into session-laravel |
| Q14 | Sealed user / cookie payload | B. Claims + cookie profile | S1 payload, `WorkosUser` fields, cookie-size test |
| Q15 | Refresh timing / failure | A. On expiry; log out only on revoke | `refresh.rs` (both modes), U7, S2 |
| Q16 | Sealing key / rotation | A. WorkOS password + previous list | `config.rs`, S1, S4, EncryptCookies handling; B forces our own verifier |
| Q17 | Logout | A. Clear + WorkOS logout URL | `routes/logout.rs` (both modes), U6, S3 |
| Q18 | Crate name | keep `laravel-rust-workos` | `Cargo.toml` name, README, docs.rs URL (U1) |
| Q19 | Dependency policy | accept aws-lc-rs, exact pins | §2.4, CI weekly job |
| Q20 | What next | scaffold M0 + v0.1 | — |
