# What Laravel Rust 0.2.0 gives (and denies) a third-party auth package

Source of truth: the crates in `~/.cargo/registry/src/index.crates.io-1949cf8c6b5b557f/`.
Path shorthands used in citations:

| Short | Crate dir |
| --- | --- |
| `lr/` | `laravel-rust-0.2.0/` (the `laravel` lib apps import) |
| `http/` | `laravel-rust-http-0.2.0/` |
| `hm/` | `laravel-rust-http-macros-0.2.0/` |
| `core/` | `laravel-rust-core-0.2.0/` |
| `client/` | `laravel-rust-client-0.2.0/` |
| `cache/` | `laravel-rust-cache-0.2.0/` |
| `events/` | `laravel-rust-events-0.2.0/` |
| `wos/` | `workos-3.7.0/` |

Empirical probe: `probe/pkg` and `probe/pkg-workos` under
`/tmp/claude-1000/-mnt-repos-lunalabsco-laravel-rust-workos/07918e6c-60f2-453f-ab77-86f911abe6bf/scratchpad/probe/` (section 6).

## TL;DR

1. **A package can register almost everything from its `ServiceProvider`**: routes (web/api/raw, with
   prefixes and groups), global and `web`/`api` group middleware, container singletons, transient
   bindings and trait objects, config sections, event listeners, console commands, schedules, ticks,
   views, embedded assets, cache, session, mail, queue and social drivers. With `database` it can also
   register migrations.
2. **A package cannot touch auth.** `Registrar.auth` is `pub(crate)` and has no accessor
   (`lr/src/container/registrar.rs:84`). Only the app's `ApplicationBuilder::with_auth` can register the
   session guard and discover `#[auth::page]` handlers (`lr/src/foundation/mod.rs:567-569`). The probe
   reproduces this as `E0616: field auth of struct Registrar is private`. So the app needs two lines:
   `with_providers(|p| { p.add(WorkosServiceProvider); })` and
   `with_auth(|auth, _| laravel_workos::auth(auth))`. Upstream fix: add `Registrar::auth(&mut self) -> &mut AuthConfig`.
3. **Auth does not need the `database` feature.** `Authenticatable`, `UserProvider`, `RequestGuard`,
   `Auth<U>`, `Authenticated<U>`, policies, `#[derive(Authenticatable)]` and `#[auth::page]` all compile
   with `laravel-rust = { default-features = false }` (probe, section 6). Only `model::Users` and
   `auth::user_id` (used by the `unique` rule's "ignore current user") are database-only.
4. **The hidden items are not blockers.** The default `UserProvider::__resolve` resolves the provider from the
   container, so a provider registered with `app.singleton(..)` built from config just works.
   `__id_column` only matters for the `unique` rule with a non-`id` key. The real blockers are the
   **unreachable** items: `RequestUser`, `Registry`, `services`, `AuthCache` and `user_id` are
   `pub(crate)` re-exports (`lr/src/auth/mod.rs:57`), so through `laravel::` no package middleware can set
   "the request's user". Only `Authenticate::via::<G>()` and test `acting_as` can.
   - Escape hatch, verified in the probe: depend on the internal crate directly with
     `laravel_http = { package = "laravel-rust-http", version = "=0.2.0", default-features = false }` (its lib is
     also named `laravel`) and call `laravel_http::auth::RequestUser::insert(request.extensions_mut(), user)` from
     our own middleware. This needs an exact version pin.
   - Even then, **a guest on a route with no session gets an error, not `None`**, from `request.user::<U>()`,
     `Auth<U>` and `Authenticated<U>` (`http/src/auth/guard.rs:355-359`). Optional auth on stateless routes is not
     expressible.
   - On `web` routes there is no gap: our middleware can log a user in through `Auth::of(request.parts())` (L8).
5. **One session guard per app, for one user type** (`http/src/auth/mod.rs:525-540`). `Authenticate`,
   `RedirectIfAuthenticated` and `RequireVerifiedEmail` all need it (`http/src/auth/middleware.rs:35,173,211`).
   A stateless `session-sealed` mode built only on a `RequestGuard` loses `login`/`logout` and those middleware.
6. **WorkOS SDK fits through its transport trait.** `workos::transport::HttpTransport` (`wos/src/transport.rs:128`)
   plus `ClientBuilder::transport` (`wos/src/client.rs:599`) let us send WorkOS calls through
   `laravel::http::client`. That gives one reqwest (0.13). The probe runs `get_user` through the SDK under
   `client::fake()`: the fake intercepts the call and the SDK decodes the faked user.
   - Caveat: outside an app context (request, command, `Application::scope`, `laravel::task::spawn`), the Laravel client
     **panics**. The transport should check `laravel::context::Context::current()` (`core/src/context/mod.rs:441`)
     and return a `TransportError` instead.
   But `aws-lc-rs` is a **non-optional** WorkOS dependency (`wos/Cargo.toml:75`), and Laravel's client docs steer
   apps away from it (`client/src/http/client.rs:72`).

---

## 1. ServiceProvider + Registrar: what a package can register

### The trait (`lr/src/foundation/provider.rs:66-113`)

```rust
pub trait ServiceProvider: Send + Sync + 'static {
    fn config(&self, config: &mut Config, env: &Env) { .. }          // :71
    fn register(&self, app: &mut Registrar) { .. }                   // :80
    fn boot(&self, app: &Container) -> impl Future<Output = Result<()>> + Send { .. } // :109
}
```

The lifecycle runs in this order (`lr/src/foundation/mod.rs:1012-1049` and `provider.rs:20-29`):

1. Every provider's `config`.
2. `config.discover("app")`, the app's `#[config::section]`.
3. The app's `with_config` files. These override provider defaults.
4. Every provider's `register`.
5. `registrar.discover("app")` and `registrar.auth.discover("app")`.
6. The app's registration callbacks: `with_services`, `with_auth`, `with_routing`, and the rest.
7. `boot`, then `booted`.

The app's callbacks run last, so they override package registrations. A later registration of the same
type replaces an earlier one (`registrar.rs:35`, `:566-568`).

### How an app adds a provider

```rust
Application::configure()
    .with_providers(|providers| { providers.add(WorkosServiceProvider); }) // lr/src/foundation/mod.rs:500
```

`Providers::add<P: ServiceProvider>(&mut self, provider: P)` is at `provider.rs:192`. Framework providers run
first (`provider.rs:166-188`). Package providers run in the order they are added. There is no auto-discovery
of package providers.

### Registrar methods (`lr/src/container/registrar.rs`)

| Purpose | Method (real signature) | Line |
| --- | --- | --- |
| Final config | `fn config(&self) -> &Config` | 147 |
| Built instance | `fn instance<T: Send+Sync+'static>(&mut self, service: T) -> &mut Self` | 456 |
| Instance under a trait object | `fn instance_as<T: ?Sized ..>(&mut self, service: Arc<T>)` | 491 |
| Transient factory | `fn bind<T, F, Fut>(&mut self, factory: F)` where `F: Fn(Container) -> Fut`, `Fut: Future<Output = Result<T>>` | 523 |
| Transient factory under a trait object | `fn bind_as<T: ?Sized, ..>(.., factory: F)` returning `Result<Arc<T>>` | 552 |
| Singleton factory (lazy, async) | `fn singleton<T, F, Fut>(&mut self, factory: F)` | 584 |
| Singleton factory under a trait object | `fn singleton_as<T: ?Sized, ..>(..)` | 633 |
| Discover a crate's `#[singleton]`/`#[bind]`, `#[listener]`, commands, `#[schedule::tasks]` | `fn discover(&mut self, crate_name: &str)` | 679 |
| Event listeners | `fn events(&mut self) -> &mut Dispatcher` | 153 |
| Session drivers | `fn sessions(&mut self) -> &mut session::Drivers` | 159 |
| Feature-flag drivers | `fn features(&mut self)` | 165 |
| Cache drivers | `fn cache(&mut self) -> &mut cache::Drivers` | 183 |
| Workflow stores | `fn workflow(&mut self)` | 256 |
| Mail transports | `fn mail(&mut self)` | 284 |
| Social login drivers | `fn social(&mut self) -> &mut auth::social::Drivers` | 316 |
| Queue drivers | `fn queue(&mut self)` | 323 |
| Routes and assets | `fn routing(&mut self) -> &mut Routing` | 329 |
| Middleware (global, web, api) | `fn middleware(&mut self) -> &mut MiddlewareConfig` | 335 |
| Views (engines, namespaces, shared data) | `fn views(&mut self) -> &mut ViewConfig` | 341 |
| Tracing layers | `fn logging(&mut self)` | 347 |
| Error reporting and rendering | `fn errors(&mut self)` | 353 |
| Head defaults | `fn head(&mut self)` | 359 |
| Console commands | `fn commands(&mut self) -> &mut Commands` (`.add::<C>()`) | 386 |
| Scheduled tasks | `fn schedule(&mut self)` | 404 |
| Repeating in-process work | `fn ticks(&mut self)` (`.every(30.seconds(), ..)`) | 423 |
| Migrations (**`database` only**) | `fn migrations(&mut self) -> &mut db::Migrations` | 440-443 |
| Search engines (**`search` only**) | `fn search(&mut self)` | 211 |
| **Auth** | **none.** The field `pub(crate) auth: AuthConfig` has no accessor | 84 |
| Is a type already bound? | `pub(crate) fn is_bound` (not available to packages) | 141 |

The `Registrar.auth` row is the gap. The only writer is `ApplicationBuilder::with_auth` (`lr/src/foundation/mod.rs:567`).

### Routes (`http/src/routing/files.rs`, `http/src/routing/router.rs`)

- `Routing::web(routes)` puts routes in the `web` group (`files.rs:26`), `api` puts them in the `api` group
  under `/api` (`:33`, prefix default `:85`), and `routes` adds raw routes with no group (`:39`).
  `assets(namespace, Embedded)` serves embedded files (`:56`).
- `Router` has `get`/`post`/`put`/`patch`/`delete`/`any`/`on` (`router.rs:96-170`), plus `prefix(..)`,
  `domain(..)`, `middleware(..)` and `without_middleware::<M>()`, which return a `RouteGroup` that you
  `.group(|r| ..)` (`router.rs:309-373`, `:521`). A single `Route` also has `.middleware(..)` (`:593`).
- **There are no string route names.** Routes are addressed by handler function: `url::route(handler, params)`
  (`http/src/routing/url.rs:50`), `Redirect::route(handler, ())`. The app can link to our handlers by path,
  for example `laravel_workos::routes::login`. Prefixes can come from config, since `register` sees the final
  config (probe does `route.prefix(&prefix).group(..)`).

### Middleware (`http/src/http/middleware/pipeline.rs`)

```rust
pub trait Middleware: Send + Sync + 'static {                       // :53
    fn handle(&self, request: Request, next: Next) -> impl Future<Output = Result<Response>> + Send;
}
```

`MiddlewareConfig` (`:1012`) has:

- `append` and `prepend`, which apply to global middleware (`:1103`, `:1109`).
- `web(|group| ..)` and `api(|group| ..)` (`:1115`, `:1121`).
- `replace(m)` and `remove::<M>()`, which apply to global, web and api together (`:1084`, `:1095`).

Defaults (`:985-992`):

- Global: `SecurityHeaders`, `TrustHosts`, `HandleCors`, `SpoofMethods`, `TrimStrings`, `ConvertEmptyStringsToNull`.
- `web`: `EncryptCookies`, `StartSession`, `PreventRequestForgery`.
- `api`: empty.

The `#[laravel::http::middleware]` attribute is also available for function middleware (`lr/src/http.rs:36`).

### Config sections (`core/src/config/mod.rs`)

- `Config::set<T: Send+Sync+'static>(&mut self, section: T)` at `:341`.
- `Config::section<T>()` panics when the section is missing (`:414-416`). `get<T>() -> Option<&T>` at `:393`.
- `Config::section_mut<T: Clone ..>()` at `:458`. **Make our config section `Clone`** so the app can tweak it in `with_config`.
- `Env::get<T>(&self, key)` at `core/src/config/env.rs:125`.
- `#[config::section]` discovery only scans the `app` crate (`lr/src/foundation/mod.rs:1021`), so a package
  sets defaults in `ServiceProvider::config`. That is the documented pattern (`provider.rs:42-47`).

### Events (`lr/src/event.rs:49`, `events/src/event/mod.rs`)

- `Dispatcher::listen(listener)` at `events/src/event/mod.rs:266`, `listen_at_dispatch` at `:291`, and `discover(crate)` at `:343`.
- `laravel::event::dispatch(event)` at `:446`. `#[derive(laravel::event::Event)]` is at `:158`. Listeners are `async fn(Event<E>, ..injected)`.
- `laravel::event::fake()` and `EventFake::dispatched::<E>()` are at `events/src/event/fake.rs:126`.
- **The framework dispatches no auth events.** There is no `Login`, `Logout`, `Authenticated` or `Failed`: a grep of
  `dispatch` in `http/src/auth` and `lr/src/auth` finds none. A WorkOS package should define and dispatch its own
  (`SignedIn`, `SignedOut`, `SessionRefreshed`, and webhook events).

### Console commands, views, migrations

- Commands: a clap struct plus a `#[laravel::console::command]` impl, registered with
  `app.commands().add::<C>()` (`registrar.rs:366-388`), or found by `app.discover(env!("CARGO_CRATE_NAME"))`.
- Views: `ViewConfig::namespace(ns, source)`, `share(key, value)` and `engine(ext, engine)`
  (`http/src/view/config.rs:39-82`). The MiniJinja engine needs the `minijinja` feature (`:31`, `:108`).
  Inertia pages need `inertia`.
- Migrations: `app.migrations().add(migrations())` with `laravel::db::migrations!(..)`, **`database` feature only**
  (`registrar.rs:427-443`).

---

## 2. Auth

### Traits (`http/src/auth/mod.rs`, re-exported at `lr/src/auth/mod.rs:61-65`)

```rust
pub trait Authenticatable: Clone + Send + Sync + 'static {          // :257
    type Id: Serialize + DeserializeOwned + PartialEq + Send + Sync + 'static;
    const LOGIN_FIELD: &'static str = "email";
    fn auth_id(&self) -> Self::Id;
    fn auth_password(&self) -> Option<&PasswordHash>;  // None = can't log in with a password
    fn remember_token(&self) -> Option<&str>;
}

pub trait UserProvider: Send + Sync + 'static {                     // :336
    type User: Authenticatable;
    fn find(&self, id: &<Self::User as Authenticatable>::Id) -> impl Future<Output = Result<Option<Self::User>>> + Send;
    fn find_for_login(&self, login: &str) -> impl Future<..> + Send;
    fn update_password(&self, user: &Self::User, password: &PasswordHash) -> impl Future<Output = Result<()>> + Send;
    fn update_remember_token(&self, user: &Self::User, token: &str) -> impl Future<Output = Result<()>> + Send;
    fn mark_email_as_verified(&self, user: &Self::User) -> impl Future<..> + Send { /* default: error */ } // :418
    #[doc(hidden)] fn __id_column() -> &'static str { "id" }                         // :431
    #[doc(hidden)] fn __resolve(container: Container) -> impl Future<Output = Result<Arc<Self>>> + Send
        where Self: Sized { async move { container.resolve::<Self>().await } }       // :438-443
}

pub trait RequestGuard: Send + Sync + 'static {                     // :490
    type User: Authenticatable;
    fn user(&self, request: &Request) -> impl Future<Output = Result<Option<Self::User>>> + Send;
}
```

Facts that shape our design:

- **`find` runs on every request that asks for the user**: `Auth::load` at `http/src/auth/guard.rs:650-688`.
  The docs say "The guard calls `find` on every request that asks for the user" (`mod.rs:340-341`).
  - Results are cached only for the rest of that request (`AuthCache`, `guard.rs:123-145`).
  - So a `store-workos` provider must keep its own cache (laravel cache, or WorkOS-JWT-derived users). It must
    not call the WorkOS API per request.
- **`find(&Id)` gets no request.** Token claims (org, role, permissions) can't reach `find` through its arguments,
  yet policies only see `&User`. There are two ways to feed claims into the user:
  - Make `Id` a composite serializable struct, for example `{ user_id, org_id, role, permissions, sid }`, stored in the
    session by `login`. `Id` only needs `Serialize + DeserializeOwned + PartialEq`. Caveats:
    - The session grows with it.
    - `Request::authenticated`/`Identify::user_key` stringify it.
    - Changing a role needs a re-login.
    - **Untested proposal.**
  - Or have our middleware put verified claims into the request context with `laravel::context::add_hidden(key, value)`.
    The provider's `find` reads them back with `context::get_hidden(key)` (`core/src/context/values.rs:61,92`;
    re-exported at `lr/src/context.rs:24-26`).
    - Hidden values are per context and "log lines don't carry" them (`values.rs:50-51`).
    - Both functions panic outside the application.
    - **Untested proposal:** the probe writes a hidden value but never reads it back in `find`.
- **`logout` always calls `update_remember_token`** with a fresh random token (`guard.rs:530-537`).
  `remember(true)` calls it when the user has no token (`guard.rs:620-628`). A WorkOS provider with no local table
  can make it a no-op. Then "logout everywhere via remember-token rotation" doesn't happen, which is fine because
  WorkOS owns sessions.
- **Password fingerprint.** The session and the remember cookie store an HMAC of `auth_password()`, or of `""`
  when it is `None` (`guard.rs:838-848`). With `None`, the fingerprint never changes, so nothing invalidates
  sessions. Our middleware must revoke them itself, as the PHP `ValidateSessionWithWorkOS` does.
- `update_password` and `attempt` are irrelevant for AuthKit users, because `auth_password() == None` makes
  `validate` fail (`guard.rs:451-467`).
- Implementing `mark_email_as_verified` is needed only if the user type derives `MustVerifyEmail`. WorkOS verifies
  emails, so don't derive it.

### `Auth<U>` and `Authenticated<U>` (`http/src/auth/guard.rs`)

```rust
pub struct Auth<U: Authenticatable>(Arc<State<U>>);                 // :178, FromRequestParts at :244
impl<U: Authenticatable> Auth<U> {
    #[doc(hidden)] pub async fn of(parts: &Parts) -> Result<Self>;  // :309
    pub async fn user(&self) -> Result<Option<U>>;                  // :379
    pub async fn id(&self) -> Result<Option<U::Id>>;                // :399
    pub async fn check(&self) -> Result<bool>;                      // :408
    pub async fn can<Args: Send, M>(&self, ability: impl Ability<U, Args, M>, args: Args) -> Result<bool>; // :419
    pub async fn authorize<Args: Send, M>(&self, ability: impl Ability<U, Args, M>, args: Args) -> Result<()>; // :431
    pub async fn validate(&self, login: &str, password: &Password) -> Result<Option<U>>; // :451
    pub fn login<'a>(&'a self, user: &'a U) -> PendingLogin<'a, U>; // :486, `.remember(bool)` :784, IntoFuture :790
    pub fn attempt<'a>(&'a self, login: &'a str, password: &'a Password) -> PendingAttempt<'a, U>; // :512
    pub async fn logout(&self) -> Result<()>;                       // :530
    pub async fn check_password(&self, password: &Password) -> Result<bool>; // :561
    pub async fn update_password(&self, password: &Password) -> Result<()>;  // :592
}
pub struct Authenticated<U>(pub U);  // :283, Deref to U, FromRequestParts at :293 (guest -> unauthenticated())
```

- `auth.login(&user).await?` regenerates the session ID and stores `{ id, fingerprint }` under `_auth.web`
  (`guard.rs:690-701`, `mod.rs:609`).
- `auth.logout().await?` rotates the remember token, queues removal of the `remember_web` cookie, and invalidates
  the session (`guard.rs:530-553`). WorkOS access and refresh tokens stored in the session are wiped with it, so
  read them before calling `logout` if we need to revoke the WorkOS session.
- `login`, `logout`, `validate` and `update_password` need the session guard and a session. On a route where
  the user came from a `RequestGuard`, they fail with a 500 (`guard.rs:743-751`).
- `Request::user::<U>()`, `Request::authenticated()`, `Request::can`/`authorize` are at `http/src/auth/request.rs:68-130`.
  `Redirect::intended(fallback, params)` is at `http/src/auth/redirect.rs:29`.

### `AuthConfig`: one session guard, any number of request guards (`http/src/auth/mod.rs:507-585`)

```rust
impl AuthConfig {
    pub fn session<P: UserProvider>(&mut self) -> &mut Self;      // :525, panics if a guard already exists (:526-532)
    pub fn discover(&mut self, crate_name: &str) -> &mut Self;     // :551, adds #[auth::page] handlers of a crate
    #[doc(hidden)] pub fn __page<H: RouteHandler<T>, T>(&mut self, kind: __PageKind, handler: H, location: &'static str); // :564
    #[doc(hidden)] pub fn finish(self) -> ..;                       // :571
}
```

- **Session guard:** exactly one per app, for one user type (`:505-506`, panic at `:527`). It is registered only
  through `with_auth`. The provider is resolved per request through `P::__resolve(container)`, which by default
  is `container.resolve::<P>()` (`mod.rs:783-785`).
- **Request guards:** unlimited. They are not registered in `AuthConfig`. A `RequestGuard` is any container
  service. `Authenticate::via::<G>()` resolves `G`, runs `G::user(&request)`, and inserts the user as the
  request's user (`http/src/auth/middleware.rs:127-161`).
  - It **rejects guests**. There is no "optional" variant that lets guests through with the user attached.
- **Can a provider be built from the container with config? Yes.** Register it as a singleton whose factory reads the
  config section:
  `app.singleton(|app| async move { Ok(WorkosUsers::new(app.config().section::<WorkosConfig>())) })`.
  The default `__resolve` resolves it, so no hidden item is needed (probe, section 6).

### Auth pages (`#[laravel::auth::page(..)]`)

- The kinds are `login`, `reset_password`, `home`, `verification_notice` and `verify_email` (`http/src/auth/mod.rs:122-156`,
  `http/src/auth/pages.rs:10-22`).
- The macro (`hm/src/auth_page.rs:9-33`) keeps the function. It emits an `inventory::submit!` of
  `::laravel::auth::__Page { crate_name: env!("CARGO_CRATE_NAME"), register }`, so it works from a package crate.
  It requires an `async fn` handler without generics (`:18-21`).
- **Discovery is app-driven.** The app discovers `"app"` automatically (`lr/src/foundation/mod.rs:1046`). Other
  crates need `AuthConfig::discover(crate)`, and only `with_auth` can call it. `Registrar::discover`
  (`registrar.rs:679-686`) does **not** cover auth pages.
- Failure modes:
  - Two handlers marked as the same page is a startup error.
  - A marked handler with no route makes the app **refuse to serve requests**; console commands still run
    (`http/src/auth/mod.rs:146-155`, `pages.rs:109-125`, `lr/src/foundation/mod.rs:335-343`, `:1212`).
  - So if our config can switch our routes off, the app's `auth.discover("laravel_workos")` must follow the same
    switch, and an app that already marks its own `login` page gets a startup conflict with ours.
  - Mitigation: export the login handler unmarked, plus a helper that marks it (`auth.__page(..)` is
    `#[doc(hidden)] pub`), or let the app mark its own page that redirects to ours.
- `Pages.login` and `.home` are `pub(crate)` (`pages.rs:77-81`), so a package can't read "the login URL" from the
  registry. It must know its own route.

### Authenticate / guest middleware redirects (`http/src/auth/middleware.rs`)

- `Authenticate` (`:29-41`) calls `registry.guard()?`. **It fails with a 500 when there is no session guard**
  (`mod.rs:629-633`). A guest gets `unauthenticated()`, a 401 error (`:52-54`).
  - The error renderer `redirect_guest` (`:62-84`) turns it into a redirect to the `login` page for browsers.
    JSON requests, and apps without a login page, keep the 401.
  - For `GET` requests it stores `url.intended` in the session (`:89-95`, `mod.rs:159`).
- `RedirectIfAuthenticated` (`:167-184`) sends logged-in users to the `home` page, or `/` without one.
- `RequireVerifiedEmail` (`:205-224`).
- `Authenticate::via::<G: RequestGuard>()` (`:127`) returns an `AuthenticateVia<G>` (`:143-161`).

### Policies, gates, roles and permissions (`http/src/auth/policy.rs`)

- There are **no named gates**. Abilities are plain functions: `Ability<U, Args, M>` is implemented for any `Fn(&U, ..)`
  or `Fn(Option<&U>, ..)` with up to 3 extra args, returning `bool`, `Access` or `Result` of either, sync or async
  (`:142-161`, macro `:163+`).
  - `#[policy] impl P { fn before(user:&U)->Option<bool>; pub fn ability(user:&U, x:&T) -> bool|Access }`
    (`http/src/auth/mod.rs:53-120`).
- `Access::allow()`, `deny(msg)`, `deny_with_status(s)` and `deny_as_not_found()` are at `policy.rs:41-64`.
- `Authorizable::can`/`authorize` are on every `Authenticatable` (`:309-340`). `Auth::can`/`authorize`
  (`guard.rs:419-433`) and `Request::can`/`authorize` (`request.rs:109-130`).
- **Roles and permissions** are fields or methods on the user type, and policies read them. The probe compiles all
  three forms:
  - `#[policy] impl WorkosPolicy { pub fn admin(user: &WorkosUser) -> bool; pub fn permission(user: &WorkosUser, p: &str) -> Access }`.
  - A free `pub fn has_permission(user: &WorkosUser, p: &str) -> bool`.
  - Calls such as `auth.authorize(WorkosPolicy::permission, "posts:write")`.
- Because abilities are generic functions, the crate can ship ready abilities such as
  `laravel_workos::abilities::has_permission`, `has_role` and `in_organization`, generic over a
  `trait WorkosIdentity { fn workos(&self) -> &WorkosClaims; }` that the app's user implements.

### `Authenticatable` without `database`: yes

- The trait and `#[derive(Authenticatable)]` are not feature-gated. The derive emits only
  `::laravel::auth::Authenticatable` and `::laravel::auth::__private::DerivedAuthenticatable` impls
  (`hm/src/authenticatable.rs:181-213`).
- The derive **requires `id`, `password` (`PasswordHash` or `Option<PasswordHash>`) and `remember_token`
  (`RememberToken` or `Option<..>`) fields** (`http/src/auth/mod.rs:167-227`). A WorkOS user without those fields
  implements the trait by hand, which takes 3 trivial methods (probe `WorkosUser`). The probe also compiles a
  derived `DerivedUser` with `default-features = false`.
- `model::Users<M>` (`lr/src/model/users.rs:78`) is the only provider that needs `database`. It needs
  `M: DerivedAuthenticatable`, so a `store-model` user model must carry `password: Option<PasswordHash>` and
  `remember_token: Option<RememberToken>` columns, even if they are always NULL.

### Social login: does AuthKit fit as an `auth::social::Driver`?

- `Registrar::social().extend("workos", |config| driver)` (`registrar.rs:316`, `lr/src/auth/social/drivers.rs:150`).
- Driver trait: `authorize_url`, `token_url`, `scopes`, `async fn user(&self, tokens: &Tokens) -> Result<Profile, Error>`
  (`drivers.rs:47-65`).
- `social::provider("workos").with([("provider","authkit")]).redirect()` adds state and PKCE, and stores them in the session
  (`lr/src/auth/social/mod.rs:324-379`). `social::user("workos")` checks state and exchanges the code (`:463-496`).
- **Lossy fit:**
  - The exchange posts `application/x-www-form-urlencoded` (`mod.rs:545-562`). The WorkOS SDK posts JSON to
    `/user_management/authenticate` (`wos/src/resources/user_management.rs:1357-1384`). Whether WorkOS accepts the
    form encoding is **unverified**.
  - `TokenResponse` keeps only `access_token`, `refresh_token`, `expires_in`, `scope` and `id_token` (`mod.rs:593-599`).
    WorkOS's `user`, `organization_id`, `impersonator` and `authentication_method` are dropped.
  - `Tokens` exposes only `access_token()`, `id_token()` and `user_info(url)` (`drivers.rs:247`, `:261`, `:299`).
  - A driver would have to decode the access-token JWT (`sub`, `org_id`, `role`, `permissions`, `sid`) and call
    `GET /user_management/users/{sub}` with the API key.
  - Credentials come from `WORKOS_CLIENT_ID`/`WORKOS_CLIENT_SECRET` (`mod.rs:636-643`), where the secret is the API key.
- Upstream fix that would make it a clean fit: `Tokens::raw() -> &serde_json::Value` (keep the full token response),
  and a JSON-body option for `exchange`.
- Recommendation: own the AuthKit flow with the WorkOS SDK. Optionally also register a `social` driver for apps that
  already use `social::redirect`.

---

## 3. Sessions, cookies, cache, HTTP client, testing

### Sessions (`lr/src/session/mod.rs:36-40`, `http/src/session/`)

- `Session` is an extractor (`http/src/session/mod.rs:49`, `:81`) with:
  - `get`, `put`, `pull`, `forget`, `has`, `flash` (`:148-240`).
  - `regenerate`, `invalidate` and `token` (CSRF) (`:268-307`).
- The `web` group's `StartSession` loads and saves it. API routes have no session.
- Drivers: cookie, file, database, redis, memory, plus `Registrar::sessions().extend(name, factory)`
  (`http/src/session/drivers.rs:49-63`). The `SessionStore` trait (`http/src/session/store.rs:56-129`) has `read`,
  `write`, `destroy`, `destroy_others` and `collect_garbage`.
- Payloads are encrypted when `SESSION_ENCRYPT` is on (`store.rs:54`).
- Where to put WorkOS access and refresh tokens: in the Laravel session, which is what the PHP package does. They are
  encrypted at rest when `SESSION_ENCRYPT` is on, or by the cookie driver plus `EncryptCookies`.
- **Watch the cookie size limit.** The default `SESSION_DRIVER` is `Cookie` (`core/src/config/session.rs:19`). With
  the cookie driver, the whole session (access-token JWT, refresh token, CSRF token, flash data) goes into one
  encrypted, base64 cookie, so it can hit the browser's ~4 KB per-cookie limit.
  - Recommend the file, database or redis driver for AuthKit apps, or store only the refresh token and session ID,
    and re-derive or cache the access token.
  - **Not measured** in the probe.

### Cookies (`lr/src/cookie.rs:28-30`, `http/src/cookie/mod.rs`)

- `EncryptCookies` is the first middleware of `web` (`cookie/mod.rs:18-37`). It **encrypts** every outgoing cookie
  and decrypts incoming ones, with values **bound to the cookie name** (`:19-21`).
  - The cipher is AES-256-CBC with HMAC-SHA256, or AES-GCM (`lr/src/crypt/mod.rs:17-18`, `core/src/crypt/mod.rs:8-12`).
    So web cookies are encrypted *and* authenticated.
  - Values that fail to decrypt are dropped (`:22`).
- `EncryptCookies::except([...])` (`:74`) can only be **replaced** in `MiddlewareConfig`, not appended to.
  - So a package that excludes its own cookie, such as WorkOS's sealed `wos-session`, clobbers the app's except-list,
    or is clobbered by it.
  - Laravel cookies are already sealed, so a second WorkOS seal is redundant inside the `web` group. A stateless
    sealed cookie is only needed on routes outside `web`.
- Set cookies with `Response::with_cookie`/`without_cookie` (`lr/src/cookie.rs:10-25`).
- `QueuedCookies`, used by `Auth` for the remember cookie, is `pub(crate)` (`cookie/mod.rs:45`). So a package can't
  queue a cookie from a non-response context, such as a listener or `Auth` helper. Our middleware must attach cookies
  to the `Response` it returns.
- Crypt helpers: `laravel::crypt::{encrypt, decrypt, encrypt_string, decrypt_string, Encrypter}` (`lr/src/crypt/mod.rs:37-40`).
  `Encrypter::keys()` handles `APP_PREVIOUS_KEYS` rotation (`core/src/crypt/mod.rs:263`).

### Cache: JWKS and user cache (`lr/src/cache/mod.rs:37-41`, `cache/src/cache.rs`)

- Free functions on the default store: `get`, `put(key, value, ttl)`, `remember(key, ttl, || async ..)` and `flexible`
  (stale-while-revalidate) (`cache.rs:347-552`).
- Named stores with `cache::store(name)`, a per-request `memo()` (`:334`), and atomic `lock(name, ttl)` (`:552`).
- Drivers: `memory`, `database` (feature), `redis` (feature), `failover`, `discard`, and custom ones via
  `Registrar::cache().extend` (`registrar.rs:172-185`).
- A natural fit for the JWKS: `cache::flexible("workos:jwks", ..)`. For a per-request user, the `#[laravel::once]`
  attribute (`lr/src/lib.rs:407`) gives request-scoped memoization.

### HTTP client: Laravel's vs WorkOS's reqwest

- Laravel: `laravel::http::client::{get, post, request, Client, fake, ...}` (`client/src/http/client.rs:53-160`).
  It is built on **reqwest 0.13** with `rustls-no-provider` (`client/Cargo.toml:73-80`) and the ring provider.
  - The docs say: "Avoid reqwest's `rustls` feature, which adds the `aws-lc-rs` provider and its C library"
    (`client/src/http/client.rs:66-74`).
  - Fakes: `client::fake()`, `.prevent_stray_requests()`, `.assert_sent(..)` and `sequence()`
    (`client/src/http/client/fake.rs:53-213`).
- WorkOS SDK 3.7.0:
  - Its default transport is **reqwest 0.12** (`wos/Cargo.toml:100-104`, features `rustls-tls`/`native-tls` `:57-66`).
  - It has a **pluggable transport**: `#[async_trait] pub trait HttpTransport: Send + Sync { async fn execute(&self, req: HttpRequest) -> Result<HttpResponse, TransportError>; }`
    (`wos/src/transport.rs:128-134`), with `ClientBuilder::transport(SharedTransport)` (`wos/src/client.rs:599`).
  - reqwest is used only in `transport/reqwest_impl.rs`, which is gated on the TLS features (`transport.rs:17-21`).
  - **But `aws-lc-rs` is non-optional** (`wos/Cargo.toml:75-76`). It is used for PKCE, random bytes and webhook HMAC
    (`wos/src/helpers/pkce.rs:4`, `util.rs:17`, `webhook_verification.rs:6-7`), and `jsonwebtoken` is built with
    `aws_lc_rs` (`wos/Cargo.toml:95-98`).
- Recommendation: depend on `workos = { default-features = false }`, implement `HttpTransport` over
  `laravel::http::client` (probe `pkg-workos`), and accept aws-lc-rs as a known cost. The transport is verified at
  runtime under `client::fake()`. Guard it with `Context::current()`, because it panics outside the app. Long term, propose an
  optional `ring` backend upstream to WorkOS.

### Testing

- `#[laravel::test(app = path::to::factory)] async fn t(app: Application)` (`lr/src/lib.rs:161-200`).
- `MakesHttpRequests` provides `app.get(..)`, `.post(..)` and others (`lr/src/testing/request.rs:57`). `TestRequest` has:
  - `.acting_as(&user)` (`:384-387`). It inserts the user as the request user for any guard type, skips the session,
    and `Authenticate::via` skips its guard.
  - `.with_session(json)` (`:364`), `.with_cookies_from(&resp)` (`:263`), `.token(t)` (`:218`), `.header`, `.form`,
    `.json` and `follow_redirects`.
- `TestResponse` has `assert_authenticated_as(&user)`, `assert_guest()`, `assert_redirect_to`,
  `assert_session_has` and many more (`lr/src/testing/response.rs:455`, `:1758`, `:1776`).
- Fakes: `http::client::fake()`, `event::fake()`, `auth::social::fake()` (`lr/src/auth/social/fake.rs:36`),
  `mail`/`queue`/`notification` fakes.
- There is **no generic `be()`** and no session-guard login helper other than `acting_as`. To test the full
  session flow, hit our login route, then reuse `with_cookies_from` (probe test).

---

## 4. Leak points

Severity: **Blocker** means the package can't do it at all. **Friction** means there is a workaround with a cost.
**Hidden-OK** means it is reachable but `#[doc(hidden)]` or `__`-prefixed.

| # | Item | Where | Severity | Effect on us | Upstream fix |
| --- | --- | --- | --- | --- | --- |
| L1 | `Registrar.auth` is `pub(crate)`, with no accessor | `lr/src/container/registrar.rs:84`; only `with_auth` writes it, `lr/src/foundation/mod.rs:567-569` | **Blocker** (workaround: the app calls our helper) | A package can't register the session guard or discover its own `#[auth::page]`s. The app must write `.with_auth(\|a, _\| laravel_workos::auth(a))`. Probe: E0616 | `pub const fn auth(&mut self) -> &mut AuthConfig` on `Registrar`, like `routing()`/`middleware()` |
| L2 | `RequestUser`, `ErasedRequestUser`, `AuthCache` unreachable via `laravel::` | `http/src/auth/mod.rs:23-24` hidden pub; `RequestUser::insert` pub at `guard.rs:110-111`; `lr/src/auth/mod.rs:57` `pub(crate) use`; probe E0603 | **Hidden-OK through the internal crate** (exact `=0.2.0` pin on `laravel-rust-http`); a gap for guests | Through `laravel::`, stateless middleware can't set the request user; it must use `Authenticate::via::<G>()`, which rejects guests. Through `laravel_http::auth::RequestUser::insert` it works (probe test passes). But a guest on a no-session route makes `request.user::<U>()` **error** (`guard.rs:355-359`), so handlers must treat the error as a guest. On `web` routes, use the session guard instead (L8) | Public `Request::set_user<U>(user)`, `Authenticate::via_optional::<G>()`, and a guest returning `Ok(None)` on no-session routes |
| L3 | `Registry` and `services()` unreachable; `Pages.login`/`.home` are `pub(crate)` | `http/src/auth/mod.rs:597-634`, `:761`; `pages.rs:77-81`; `lr/src/auth/mod.rs:57`; probe E0603 | Friction | We can't ask "is there a session guard?" or "what's the login URL?" at runtime | `auth::login_url()`, `auth::has_session_guard()` |
| L4 | `auth::user_id` is database-only and unreachable | `http/src/auth/mod.rs:727-743`; used by `lr/src/validation/database.rs:243`; probe E0425 | Low | Only affects `#[validate(unique(.., ignore user))]`. That rule needs `database` anyway | None needed |
| L5 | `UserProvider::__id_column` is `#[doc(hidden)]` | `http/src/auth/mod.rs:430-433`; read at `:536` | Hidden-OK | Only needed if `store-db`/`store-model` keys users by a column other than `id` and the app uses the `unique` ignore-user rule. We can override it | Make it public: `const ID_COLUMN: &str = "id"` |
| L6 | `UserProvider::__resolve` is `#[doc(hidden)]` | `http/src/auth/mod.rs:437-443`; `model/users.rs:155` overrides it | Hidden-OK, **not needed** | The default resolves the provider from the container. Overriding it would only let a provider build itself without a container binding, as `model::Users` does | Make it public, or document that the default is the contract |
| L7 | `AuthConfig::__page` and `__PageKind` are `#[doc(hidden)]` pub | `http/src/auth/mod.rs:563-566`; `pages.rs:8-22`; `lr/src/auth/mod.rs:59` | Hidden-OK | Lets our helper mark (or not mark) our login handler at runtime, depending on config, instead of a static `#[auth::page(login)]` that the app might conflict with | Public `AuthConfig::login_page(handler)` / `home_page(handler)` |
| L8 | `Auth::of(&Parts)` is `#[doc(hidden)]` pub | `http/src/auth/guard.rs:308-309` | Hidden-OK | Gets `Auth<U>` inside middleware that only has a `Request` (`Auth::of(request.parts())`), for example to log in or out from a refresh middleware. Alternative: `request.user::<U>()` (`request.rs:68`). Not exercised in the probe | Make it public |
| L9 | Exactly one session guard per app | `http/src/auth/mod.rs:525-532` panic | Design constraint | Our user type *is* the app's session-guard user. An app can't keep its own password users and WorkOS users as two guards, so one type must cover both | Multi-guard support (probably not coming) |
| L10 | `Authenticate`, `RedirectIfAuthenticated` and `RequireVerifiedEmail` require a session guard | `http/src/auth/middleware.rs:35,173,211` → `mod.rs:629-633` | Constraint | A stateless `session-sealed` mode with no session guard can't use the built-in middleware, `login` or `logout` (`guard.rs:743-751`). Ship our own middleware for it | Make guard-less behaviour possible |
| L11 | `EncryptCookies::except` is replace-only | `http/src/cookie/mod.rs:74`; `pipeline.rs:1084` | Friction | We can't add `wos-session` to the except-list without clobbering the app's | `EncryptCookies::also_except(..)` or a registrar hook |
| L12 | `QueuedCookies` is `pub(crate)` | `http/src/cookie/mod.rs:45` | Friction | We can't queue cookies outside a response | Public `cookie::queue(cookie)` |
| L13 | `social::Tokens` hides the raw token response | `lr/src/auth/social/drivers.rs:230-234`; `mod.rs:593-599` | Friction | AuthKit as a social driver loses `user`, `organization_id` and `impersonator` | `Tokens::raw()`, and a JSON exchange option |
| L14 | No auth events | grep: no `dispatch` in `http/src/auth`, `lr/src/auth` | Gap | We define and dispatch our own events | Framework `auth::events::{Login, Logout, ..}` |
| L15 | `#[derive(Authenticatable)]` requires password and remember-token fields | `http/src/auth/mod.rs:208-227` | Friction for `store-model` | `model::Users<M>` needs `M: DerivedAuthenticatable` (`http/src/auth/mod.rs:825-836`), so a WorkOS model needs dummy nullable `password`/`remember_token` columns | `#[auth(no_password)]` / `#[auth(no_remember_token)]` markers |
| L16 | `database` feature without a driver doesn't compile | `lr/src/lib.rs:76-83` `compile_error!`; probe: E0004 in `laravel-rust-database` `db/neutral.rs:247` even earlier | Packaging | Our `store-db`/`store-model` can't forward plain `laravel-rust/database` alone. CI and docs.rs must pick a driver | None (by design). See section 5 |

---

## 5. Feature flags our crate must forward or depend on

laravel-rust 0.2.0 features (`lr/Cargo.toml` `[features]`):

- Defaults: `inertia` and `minijinja`.
- `database` (internal), plus `database-sqlite`, `database-postgres`, `database-mysql`.
- `redis`, `s3`, `sqs`, `ses`, `opentelemetry`, `reverb`, `search` (which implies `database`).

| Our feature | laravel-rust needs | Notes |
| --- | --- | --- |
| core (always) | `default-features = false`, **nothing else** | Auth, routing, middleware, sessions (cookie/file/memory), cookies, crypt, cache (memory), the HTTP client, events, testing, policies and `#[auth::page]` all compile with no laravel features (probe) |
| `store-memory` | none | |
| `store-workos` | none | Uses `laravel::cache`. Redis or database cache stores are the app's choice |
| `store-db` (`db::query!`) | `laravel-rust/database` | **Plain `database` alone fails to compile** (L16). In the app, Cargo unifies it with the app's `database-postgres` etc., so forwarding `database` is correct for consumers. But our own CI, tests and docs.rs need a driver: run tests with `--features laravel-rust/database-sqlite` (a dev-dependency feature), and set `[package.metadata.docs.rs] features = ["store-db", "laravel-rust/database-sqlite"]`. Optionally expose passthroughs `sqlite`/`postgres`/`mysql` |
| `store-model` | `laravel-rust/database` (+ same note) | The user model needs dummy `password`/`remember_token` columns (L15) |
| `views` / Blade-like pages | `laravel-rust/minijinja` | Only if we ship HTML views |
| `inertia` | `laravel-rust/inertia` | Only if we ship Inertia page props or helpers |
| migrations | `laravel-rust/database` | `Registrar::migrations()` and `db::migrations!` are database-only |

- Do **not** enable laravel-rust's default features from the library. Inertia and MiniJinja pull large dependency trees,
  and feature unification means the app decides.
- Keep the laravel-rust dependency `=0.2.0` or `~0.2`. The framework is 0.x and pins its own subcrates with `=` versions.

---

## 6. Empirical check (probe)

Location: `/tmp/claude-1000/-mnt-repos-lunalabsco-laravel-rust-workos/07918e6c-60f2-453f-ab77-86f911abe6bf/scratchpad/probe/pkg`
(its own `[workspace]`, so the coordinator's probe `main.rs` is untouched), with toolchain rustc 1.100.1.

`Cargo.toml`:

```toml
[dependencies]
laravel-rust = { version = "=0.2.0", default-features = false }
serde = { version = "1", features = ["derive"] }
[features]
db = ["laravel-rust/database"]
db-sqlite = ["laravel-rust/database-sqlite"]
```

`src/lib.rs` contents:

- `WorkosConfig` (Clone), set in `ServiceProvider::config` from `WORKOS_*` env.
- `WorkosUser`, with a hand-written `Authenticatable`: `Id = String`, no password, no remember token.
- `DerivedUser`, with `#[derive(Authenticatable)]`.
- `MemoryUsers`, a `UserProvider` over `RwLock<Vec<WorkosUser>>`, registered with `app.singleton(|app| ..)` that reads
  `app.config().section::<WorkosConfig>()`.
- `BearerGuard`, a `RequestGuard` built by a singleton factory that resolves `MemoryUsers`.
- `#[policy] WorkosPolicy::{admin, permission}` and a free `has_permission`.
- A `SignedIn` event (derive) with a listener.
- A trivial `Middleware`, appended to the `web` group, that writes `context::add_hidden`.
- `#[laravel::auth::page(login)] login` handler (calls `auth.login(&user)` and dispatches the event), plus `me`
  (`Authenticated<WorkosUser>`), `admin` (`auth.authorize(..)`), `logout` and `api_me`.
- `WorkosServiceProvider::register`:
  - `routing().web(..)` with `prefix(&config.prefix).group(..)` and `.middleware(Authenticate)`.
  - `routing().api(..)` with `Authenticate::via::<BearerGuard>()`.
  - `middleware().web(..)`, `events().listen(..)` and `discover(env!("CARGO_CRATE_NAME"))`.
- `pub fn configure_auth(auth: &mut AuthConfig) { auth.session::<MemoryUsers>(); auth.discover(env!("CARGO_CRATE_NAME")); }`.

Results:

| Check | Command | Result |
| --- | --- | --- |
| Lib compiles with no laravel features | `cargo check` | **OK** (`Finished dev profile`). `cargo tree -e features -i laravel-rust` shows no laravel-rust feature enabled |
| Package touching auth from `register` | uncomment `let _ = &mut app.auth;` | **E0616**: `field auth of struct Registrar is private` (src/lib.rs:245) |
| Reaching the unreachable auth items | `use laravel::auth::RequestUser; use laravel::auth::Registry; laravel::auth::user_id(r)` | **E0603** `struct RequestUser is private` and `struct Registry is private` (both pointing at `lr/src/auth/mod.rs:57`), plus **E0425** `cannot find function user_id in module laravel::auth` |
| `database` without a driver | `cargo check --features db` (our `db = ["laravel-rust/database"]`) | **Fails** with E0004 non-exhaustive patterns in `laravel-rust-database` (`db/neutral/transaction.rs:91`, `db/neutral.rs:247`), before even reaching `lr/src/lib.rs:83`'s `compile_error!` |
| `database-sqlite` | `cargo check --features db-sqlite` (our `db-sqlite = ["laravel-rust/database-sqlite"]`) | **OK** |
| Behaviour | `cargo test` (`tests/flow.rs`, app = `with_providers(WorkosServiceProvider)` + `with_auth(configure_auth)` + APP_KEY) | **8/8 pass**, listed below |

The eight passing tests:

1. `guest_is_redirected_to_the_package_login_page`: `GET /workos/me` as a guest redirects to the package's
   `#[auth::page(login)]` route. This works only because the app called `configure_auth`, which runs `auth.discover("probe_pkg")`.
2. `package_route_logs_in_through_the_session_guard`: a package handler calls `Auth<WorkosUser>::login`, the session
   stores the user (`assert_authenticated_as`), and the next request with the cookies sees `Authenticated<WorkosUser>`.
3. `policy_reads_roles_and_permissions_from_the_user`: `auth.authorize(WorkosPolicy::admin, ())` and
   `(WorkosPolicy::permission, "posts:write")` give 200 for an admin and 403 for a member, with `acting_as`.
4. `request_guard_authenticates_api_route`: `Authenticate::via::<BearerGuard>()` on an api route gives 200 with a
   bearer token and 401 without one.
5. `logout_works_without_remember_tokens`: `auth.logout()` with a no-op `update_remember_token` redirects and leaves a guest.
6. `logout_really_logs_a_logged_in_user_out`: the same cookie and session setup first gets 200 on `/workos/me`, so the user
   is logged in, then `POST /workos/logout` leaves a guest. This shows logout runs against a real logged-in user,
   including the no-op `update_remember_token`.
7. `logout_with_acting_as`: logout also works for an `acting_as` user on a `web` route.
8. `internal_crate_middleware_sets_optional_user`: package middleware on an `api` route calls
   `laravel_http::auth::RequestUser::insert`, and the handler's `request.user::<WorkosUser>()` returns the user.
   - With a token, it returns `user user_01`.
   - Without a token, it returns `error: can't authenticate the user: this route has no request guard and no session;
     add Authenticate::via::<G>() to the route, or move it to the web group`. This is the L2 guest gap.

WorkOS SDK through Laravel's client (`probe/pkg-workos`):

- Setup: `workos = { version = "=3.7.0", default-features = false }`, `impl workos::transport::HttpTransport for LaravelTransport`
  over `laravel::http::client::request(method, url).header(..).body(bytes, ct).send()`, mapping
  `client::Error::Connection` to `TransportError::connect`, and `workos::Client::builder().api_key(..).client_id(..).transport(Arc::new(LaravelTransport)).build()`.
- `cargo check` passes.
- `cargo tree -i reqwest` shows **only reqwest 0.13.5**, from laravel-rust-client.
- The original probe with default WorkOS features has **both reqwest 0.12.28 and 0.13.5** (`cargo tree -d`).
- `cargo tree -i aws-lc-rs` shows aws-lc-rs 1.19.0 still pulled in by `workos` directly and by `jsonwebtoken 10.3.0`.
- `cargo test`, 2/2 pass:
  - `laravel_fake_intercepts_workos_sdk_calls`: inside `#[laravel::test(app = ..)]`, `client::fake().with("api.workos.com/*", json!(user)).prevent_stray_requests()`.
    `workos.user_management().get_user("user_01")` goes through the fake, `assert_sent` confirms the URL
    `/user_management/users/user_01` and the header `authorization: Bearer sk_test_123`, and the SDK decodes the user.
  - `workos_call_outside_an_application_context`: the same call on a plain tokio runtime **panics** with
    "`laravel::http::client` can only be used inside the application: while it handles a request or runs a command, in
    `Application::scope`, or in a task spawned with `laravel::task::spawn`" (`core/src/context/mod.rs:679`). The
    production transport must check `Context::current()` first. Background work must use `laravel::task::spawn`
    (`core/src/task.rs:204`).

### Features required

**None.** Everything in the probe (provider, routes, middleware, events, the container, the session guard, a
request guard, policies, the derive, auth pages, tests) builds with `laravel-rust = { default-features = false }`.
`database` is needed only for `db::query!`, `model::*` and migrations, and then only together with a driver feature.

### What the app must write (minimum)

```rust
Application::configure()
    .with_providers(|p| { p.add(laravel_workos::WorkosServiceProvider); })
    .with_auth(|auth, _| laravel_workos::auth(auth))   // L1: unavoidable until Registrar::auth() exists
```

To shrink this to one call, ship an extension trait on `ApplicationBuilder`, for example
`trait WithWorkos { fn with_workos(self) -> Self; }`, that calls `with_providers` and `with_auth`. Both are
public builder methods (`lr/src/foundation/mod.rs:500`, `:567`).

---

## Upstream PR shortlist (smallest first)

1. `Registrar::auth(&mut self) -> &mut AuthConfig`. This one-liner removes the app-side `with_auth` boilerplate (L1).
2. Public `AuthConfig::login_page(handler)` / `home_page(handler)`, stabilizing `__page` (L7). Packages can then mark
   pages conditionally from config, instead of with a static attribute.
3. Public way to set the request's user from middleware (`RequestUser::insert` or `Request::set_user`), plus
   `Authenticate::via_optional::<G>()` (L2).
4. Stabilize `UserProvider::__id_column` as `ID_COLUMN` (L5), and document `__resolve`'s default as the contract (L6).
5. `EncryptCookies::also_except` (L11) and a public `cookie::queue` (L12).
6. Framework auth events (L14).
7. `social::Tokens::raw()` and a JSON exchange option (L13).
8. `#[auth(no_password)]` / `#[auth(no_remember_token)]` on the derive (L15).
