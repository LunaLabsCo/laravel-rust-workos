# laravel-rust-workos

[WorkOS AuthKit](https://workos.com/docs/user-management) for [Laravel Rust](https://github.com/laravel/rust-framework): login, sessions, organization roles and permissions, and user sync.

> **Unaffiliated community package.** This crate is not made, endorsed or supported by Laravel or WorkOS. The `laravel-rust-` prefix follows the framework's naming so the crate is easy to find; it doesn't make the crate official. It follows the PHP [`laravel/workos`](https://github.com/laravel/workos) package wherever Rust and Laravel Rust allow; [Differences from laravel/workos](#differences-from-laravelworkos-php) lists where it doesn't.

**Status: 0.1.** AuthKit login, the session-laravel mode, the memory, WorkOS API and database stores, roles and permissions in policies, and the testing kit are implemented. Sealed-cookie sessions, webhooks and `ModelStore` are planned for 0.2 and 0.3: their features compile but [aren't implemented yet](#not-implemented-yet).

## Install

```toml
[dependencies]
laravel-rust = "=0.2.0"
laravel-rust-workos = "0.1"
```

The `workos` SDK builds [`aws-lc-rs`](https://crates.io/crates/aws-lc-rs), which needs `cmake` and a C compiler on the build machine.

## Setup

One line in your application builder:

```rust
use laravel::Application;
use laravel_workos::{WithWorkos, store::WorkosApiStore};

pub fn app() -> Application {
    Application::configure()
        .with_workos::<WorkosApiStore>() // our provider + the session guard
        .with_routing(|routing, _config| { /* your routes */ })
        .create()
}
```

`with_workos::<Store>()` adds our service provider and registers the session guard over your chosen store. A package can't register auth from its provider in Laravel Rust 0.2, so this is the one line you write. The explicit form is:

```rust
Application::configure()
    .with_providers(|p| { p.add(laravel_workos::WorkosServiceProvider::<WorkosApiStore>::new()); })
    .with_auth(|auth, config| laravel_workos::auth::<WorkosApiStore>(auth, config))
```

Your own `with_auth` calls still work, but don't register a second session guard: the framework allows one.

Then set the credentials from the WorkOS dashboard in `.env`, and register the redirect URL there too:

```dotenv
WORKOS_CLIENT_ID=client_...
WORKOS_API_KEY=sk_...
WORKOS_REDIRECT_URL=https://app.test/workos/callback
```

You get these routes, in the `web` group:

| Method | Path | Handler |
| --- | --- | --- |
| GET | `/workos/login` | `laravel_workos::routes::login`, marked as the app's login page |
| GET | `/workos/callback` | `laravel_workos::routes::callback` |
| POST | `/workos/logout` | `laravel_workos::routes::logout` (CSRF-protected, like any `web` POST) |

Guests that hit an `Authenticate` route are sent to `/workos/login`. After the callback the user lands on the page they came from (same origin only), or on `WORKOS_HOME`. Logout ends the local session and then redirects to WorkOS's logout URL, which ends the WorkOS session and returns to `WORKOS_LOGOUT_REDIRECT`.

### Configuration

Every setting is read from the environment. You can also change the `WorkosConfig` section in `with_config`.

| Env var | Default | Meaning |
| --- | --- | --- |
| `WORKOS_CLIENT_ID` | required at first use | Client ID (`client_…`) |
| `WORKOS_API_KEY` | required at first use | API key (`sk_…`) |
| `WORKOS_REDIRECT_URL` | required at first use | Absolute URL of the callback route, as registered in WorkOS |
| `WORKOS_BASE_URL` | `https://api.workos.com` | API base URL |
| `WORKOS_ROUTES` | `true` | `false` registers none of our routes |
| `WORKOS_PREFIX` | `/workos` | Route prefix |
| `WORKOS_MARK_LOGIN_PAGE` | `true` | Mark our login route as the login page; set `false` when the app marks its own |
| `WORKOS_HOME` | `/` | Where the callback lands when there is no previous page |
| `WORKOS_LOGOUT_REDIRECT` | none (WorkOS's dashboard default) | The `return_to` for WorkOS's logout URL |
| `WORKOS_USER_CACHE_TTL` | `300` | Seconds `WorkosApiStore` caches a user |
| `WORKOS_WEBHOOK_SECRET` | none | `webhooks` (v0.2): read and validated, unused in 0.1 |
| `WORKOS_WEBHOOK_PATH` | `/webhooks/workos` | `webhooks` (v0.2): read and validated, unused in 0.1 |
| `WORKOS_SYNC_DELETE` | `false` | `webhooks` (v0.2): read, unused in 0.1 |
| `WORKOS_COOKIE_PASSWORD` | none | `session-sealed` (v0.3): 64 hex characters; read and validated, unused in 0.1 |
| `WORKOS_COOKIE_PREVIOUS_PASSWORDS` | empty | `session-sealed` (v0.3): comma-separated; read and validated, unused in 0.1 |
| `WORKOS_COOKIE_NAME` | `wos-session` | `session-sealed` (v0.3): read and validated, unused in 0.1 |

Like the PHP package, missing credentials are reported when they are first needed, so the app and its tests boot without them. A value that is set but malformed (a relative redirect URL, a bad prefix, a cookie password that isn't 64 hex characters) fails at boot.

## Policies and handlers

Handlers and policies take a `Member<U>`: your user plus the verified WorkOS claims of the session (organization, role, roles, permissions, session ID, impersonator). It derefs to `U`.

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

async fn edit(request: Request) -> laravel::Result<String> {
    let project = /* … */;
    request.authorize::<Member<User>, _, _>(ProjectPolicy::update, &project).await?;
    Ok("ok".into())
}

async fn landing(member: Option<Member<User>>) -> String { /* `None` for guests */ }
```

- `has_role(r)` checks the `role` claim and the `roles` list.
- `can_do(p)` checks `permissions`. It is always `false` without an organization.
- `in_org(id)` compares the organization ID. The organization is optional (`organization()` returns an `Option`), and each policy decides what a missing one means.
- `laravel_workos::prelude` also exports the ready-made abilities `has_permission`, `has_role` and `in_organization`.

The claims come only from the access token, which is verified on every request with the SDK's own checks.

## Stores

The store decides where the local user comes from. Each store is its own type, and you name one in `with_workos::<Store>()`.

| Store | Feature | User type | Notes |
| --- | --- | --- | --- |
| `WorkosApiStore` | `store-workos` (default) | `WorkosUser` (ID = WorkOS user ID) | No table. Users come from the WorkOS API through the Laravel cache. |
| `DbStore` | `store-db` + a driver | `DbUser` (`i64` ID) | A `users` table with the PHP package's columns, plus a migration. |
| `MemoryStore` | `store-memory` | `WorkosUser` | In memory, seedable; for tests, previews and demos. |

### `WorkosApiStore` and the cache

`find` runs on every request that needs the user, so `WorkosApiStore` reads `workos:user:{id}` from the Laravel cache and calls the WorkOS API only on a miss, at most once per `WORKOS_USER_CACHE_TTL`.

There is no local table, so `UserRegistered` (the "first sign-in" event) relies on the cache too: a long-lived `workos:user:{id}:seen` marker records that the app has seen the user. With the in-memory cache (the framework default), a restart forgets every marker, and each server keeps its own. **If you act on `UserRegistered`, use the redis or database cache store in production.**

### `DbStore` and your `users` table

`DbStore` reads and writes the literal `users` table with the PHP package's columns: `id`, `name`, `email`, `workos_id` (unique), `avatar`, `email_verified_at`. Like PHP, the first sign-in creates the row, and later sign-ins update only `avatar`.

Its migration (registered only when your app uses `DbStore`) creates the table, or adds `workos_id`, `avatar` and `email_verified_at` to an existing one. It doesn't touch your other columns. **If your existing `users` table has other required columns, such as a `NOT NULL` `password` from a password-based setup, inserting a WorkOS user fails.** Make those columns nullable or give them defaults.

### Database drivers

`store-db` needs a Laravel Rust database driver. Enable our `sqlite`, `postgres` or `mysql` feature, or the matching `laravel-rust/database-<driver>` feature in your app. A crate can't detect a dependency's features, so without a driver the build fails with Laravel Rust's own error, not ours.

## Sessions, refresh and logout

The WorkOS access and refresh tokens live in the Laravel session (about 2 KB). Our middleware runs at the end of the `web` group. On each request that has tokens, it does the following:

1. It verifies the access token.
2. If verification fails for any reason a refresh could fix, it refreshes once. That covers an expired token, a bad signature, an unknown key, and a JWKS outage. Concurrent requests that present the same refresh token share one WorkOS call, so token rotation never logs a user out. This is per process; see [below](#several-servers).
3. It inserts the `Member<U>`.

**A failed refresh logs the user out. This includes a WorkOS outage** (PHP behaviour). The middleware logs the user out, dispatches `SessionInvalidated`, and redirects to `/`. A request that expects JSON gets a `401` instead. Tokens that a refresh can't fix (an impersonator mismatch, an agent or widget token) log out directly, without a refresh.

> **`SESSION_DRIVER=cookie`:** the cookie driver puts the whole session, tokens included, in one cookie, which gets close to the browser's 4 KB limit. The provider logs a warning at boot. Use the file, database or redis session driver.

### Several servers

The refresh single-flight is per process. Servers that share sessions without sticky routing can still race on a refresh token rotation, and the loser is logged out. Use sticky sessions for now.

### Events

| Event | When |
| --- | --- |
| `SignedIn` | The callback signed a user in |
| `SignedOut` | Our logout route signed a user out |
| `SessionRefreshed` | The middleware refreshed a session (once per WorkOS call) |
| `SessionInvalidated` | The middleware logged a user out (rejected token or failed refresh) |
| `UserRegistered` | The callback created a local user for a first-time WorkOS user (PHP fires `Registered`) |

Listen with `app.events().listen(|event: Event<SignedIn>| async move { … })`.

## Testing

The `testing` feature (use it in `[dev-dependencies]`) has these helpers:

- `FakeWorkos`: an in-process WorkOS that serves JWKS, code and refresh grants, users, events and session revocation, and records every request.
- `TestWorkos::install(builder, &fake)`: makes the app use the fake.
- `TokenBuilder`: mints access tokens that pass the SDK's checks.
- `MemberBuilder`: builds a member for `acting_as(&member)`.
- `session_with_tokens(&tokens)`: exercises the real middleware.

```rust
let user = WorkosUser::from(&profile("user_01", "ada@example.com"));
let member = MemberBuilder::new(user).org("org_acme").permissions(["projects:read"]).build();
app.get("/orgs/org_acme/projects").acting_as(&member).await.assert_ok();
```

[`examples/demo`](https://github.com/LunaLabsCo/laravel-rust-workos/tree/main/examples/demo) is a complete app: login, a policy, logout. Its test runs the whole flow against `FakeWorkos`.

## Features

| Feature | Enables | Default |
| --- | --- | --- |
| `session-laravel` | Tokens in the Laravel session; `with_workos::<Store>()` | yes |
| `store-workos` | `WorkosApiStore` | yes |
| `store-memory` | `MemoryStore` | no |
| `store-db` | `DbStore` + its migration; needs a driver | no |
| `sqlite` / `postgres` / `mysql` | The matching Laravel Rust database driver | no |
| `testing` | The test kit (enables `store-memory`) | no |
| `session-sealed` | Tokens in a sealed cookie; `with_workos_sealed()` | no (**v0.3, not implemented**) |
| `store-model` | `ModelStore<M>` over your own model | no (**v0.2, not implemented**) |
| `webhooks` | `POST /webhooks/workos`, user sync, typed events, Events API poller | no (**v0.2, not implemented**) |

`session-laravel` needs a store. The features are additive: you can compile several stores, and you pick one by naming it.

### Not implemented yet

`session-sealed`, `store-model` and `webhooks` compile, so their planned API is visible on docs.rs, but their functions panic with `todo!()` in 0.1. Don't enable them in an app yet. The account routes (password reset, email change, account deletion) and the `workos:cookie-password` and `workos:sync-events` commands are also planned for later releases.

## Differences from laravel/workos (PHP)

These are deliberate deviations from the PHP package:

- **The package registers the routes.** The PHP package ships request classes that the app wires into its own routes. Here the provider registers login, callback and logout under `WORKOS_PREFIX`. Use `WORKOS_ROUTES=false` to opt out, or `WORKOS_MARK_LOGIN_PAGE=false` to keep your own login page.
- **The session middleware covers the whole `web` group.** PHP's `ValidateSessionWithWorkOS` is opt-in per route. Because ours runs everywhere, a session without WorkOS tokens (a guest, or a user signed in another way) passes through instead of being logged out.
- **Roles and permissions reach policies through `Member<U>`.** PHP has no roles support. The claims come only from the access token, as in PHP. There is no organization switching and no `RequireOrganization` middleware: the organization is optional, and each policy decides.
- **Refresh is single-flight per refresh token, within a process.** PHP refreshes in each request independently, and since WorkOS refresh tokens are single-use, two concurrent refreshes would likely log one request out; here they share one WorkOS call.
- **The callback only returns to a same-origin previous URL.** It also never returns to the app root or to our own routes, which would loop. PHP redirects to `URL::previous()` unchecked.
- **A failed refresh that expects JSON gets a `401`.** Other requests are redirected to `/`, like PHP.
- **A guest authorizing against `Member<U>` gets `403`, not `500`.** This applies on `web` routes only, where our middleware runs.
- **Error statuses for WorkOS failures:** when WorkOS answers a server-side call with a 4xx (such as a bad API key), the response is a `500`, because the browser didn't cause it. A `429` from WorkOS becomes a `503`, and an outage or a timeout becomes a `502`, `503` or `504`. A callback code that WorkOS rejects is a `400`, and a bad or missing login state is a `403`, like PHP.
- **`WorkosApiStore` has no PHP counterpart.** It has no table, so "first sign-in" is tracked with a cache marker (see above). `DbStore` matches PHP's columns and its create and update rules.
- **User names skip blank parts.** A user with no first or last name gets no name. PHP joins the raw values, which gives `" "`.
- **The tokens are kept under one `workos` session key.** PHP keeps them in separate `workos_access_token` and `workos_refresh_token` keys, so sessions don't carry over between a PHP and a Rust app.
- **The erased request user survives a same-request logout.** After the middleware logs a user out, `request.authenticated()` is still `true` for the rest of that request. This only affects `Throttle` keys and `current_password`.

## Compatibility

| laravel-rust-workos | laravel-rust | workos | MSRV |
| --- | --- | --- | --- |
| 0.1 | =0.2.0 | =3.7.0 | 1.99 |

The crate uses two hidden framework APIs, `laravel-rust-http`'s `RequestUser::insert` and `AuthConfig::__page`, so it pins Laravel Rust exactly. Every framework release needs a release of this crate. The upstream changes that would remove these workarounds are listed in [`docs/UPSTREAM.md`](https://github.com/LunaLabsCo/laravel-rust-workos/blob/main/docs/UPSTREAM.md).

## Development

```sh
cargo test
cargo test -p demo
cargo xtask matrix          # the CI feature matrix, locally (needs cargo-hack)
cargo xtask matrix --list   # just print the rows
```

The design and build plan live in [`docs/PLAN.md`](https://github.com/LunaLabsCo/laravel-rust-workos/blob/main/docs/PLAN.md), and the decisions that override it live in [`docs/DECISIONS.md`](https://github.com/LunaLabsCo/laravel-rust-workos/blob/main/docs/DECISIONS.md).

## License

MIT
