# laravel-rust-workos

[WorkOS AuthKit](https://workos.com/docs/user-management) for [Laravel Rust](https://github.com/laravel/rust-framework): login, sessions, organization roles and permissions, and user sync.

> **Unaffiliated community package.** This crate is not made, endorsed or supported by Laravel or WorkOS. The `laravel-rust-` prefix follows the framework's naming so the crate is easy to find; it doesn't make the crate official. It follows the PHP [`laravel/workos`](https://github.com/laravel/workos) package wherever Rust and Laravel Rust allow; [Differences from laravel/workos](#differences-from-laravelworkos-php) lists where it doesn't.

**Status: 0.1, plus `ModelStore` (unreleased).** AuthKit login, the session-laravel mode, the memory, WorkOS API, database and model stores, roles and permissions in policies, and the testing kit are implemented. Sealed-cookie sessions and webhooks are planned for 0.2 and 0.3: their features compile but [aren't implemented yet](#not-implemented-yet).

## Install

```toml
[dependencies]
laravel-rust = "=0.2.0"
laravel-rust-workos = "0.1"
```

The `workos` SDK builds [`aws-lc-rs`](https://crates.io/crates/aws-lc-rs), which needs `cmake` and a C compiler on the build machine.

## Setup

Laravel Rust 0.2 allows one session guard per app, so the setup depends on whether your app already logs users in:

- **A new app** without login: [`with_workos::<Store>()`](#a-new-app) registers our provider and the session guard.
- **An app that already has login**, such as one from the official starter kit (`auth.session::<model::Users<User>>()`): keep your guard and add only our provider, with [`ModelStore<User>`](#an-app-that-already-has-login). WorkOS users then sign in as your own `User`, and password login keeps working.

Either way, set the credentials from the WorkOS dashboard in `.env`, and register the redirect URL there too:

```dotenv
WORKOS_CLIENT_ID=client_...
WORKOS_API_KEY=sk_...
WORKOS_REDIRECT_URL=https://app.test/workos/callback
```

### A new app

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

Your own `with_auth` calls still work, but they must not register a session guard. If your app already registered one before `with_workos`, the app panics at startup with a message that points at your `with_workos` line and shows the [existing-app setup](#an-app-that-already-has-login). If your guard is registered after `with_workos`, the framework panics at your `auth.session` line instead ("the session guard already logs in …").

### An app that already has login

Keep your guard and your login page, and add `ModelStore<User>` over your own model. Enable `store-model` and a database driver:

```toml
laravel-rust-workos = { version = "0.1", features = ["store-model", "sqlite"] }
```

**1. A migration** for the two columns the PHP package adds. `workos_id` is nullable because your password users don't have one:

```rust
pub async fn migrate(tx: &mut AnyTransaction<'_>) -> laravel::Result<()> {
    tx.schema()
        .alter("users", |table| {
            table.string("workos_id").nullable().unique();
            table.text("avatar").nullable();
        })
        .await
}
```

**2. The columns on your model, and `WorkosModel`.** The crate finds users by `workos_id`. Creating and updating them is yours, with your own `create!` and `update!`, like the PHP package's `createUsing` and `updateUsing`:

```rust
use laravel::model::{create, update};
use laravel_workos::store::{Profile, WorkosModel};

#[model]
#[derive(Authenticatable)]
pub struct User {
    // … your existing fields, including `password` and `remember_token` …
    pub workos_id: Option<String>,
    pub avatar: Option<String>,
}

impl WorkosModel for User {
    fn workos_id(&self) -> Option<&str> {
        self.workos_id.as_deref()
    }

    // First sign-in: PHP's `createUsing`.
    async fn create_from_profile(profile: &Profile) -> laravel::Result<Self> {
        create!(User {
            name: profile.name().unwrap_or_default(),
            email: profile.email.clone(),
            email_verified_at: laravel::now(),
            workos_id: profile.workos_id.clone(),
            avatar: profile.avatar_url.clone().unwrap_or_default(),
            // Required by the `Authenticatable` derive: an unguessable password, so the user
            // signs in with WorkOS (or after a password reset).
            password: laravel::str::random(64),
        })
        .await
    }

    // Optional: later sign-ins, PHP's `updateUsing`, which updates only the avatar. The default
    // does nothing, so leave it out if your model has no avatar.
    async fn update_from_profile(&mut self, profile: &Profile) -> laravel::Result<()> {
        update!(self { avatar: profile.avatar_url.clone().unwrap_or_default() }).await
    }

    // Optional: link an existing password user on their first WorkOS sign-in.
    async fn find_existing(profile: &Profile) -> laravel::Result<Option<Self>> {
        // Only an email WorkOS verified. Without this check, anyone who adds your user's email
        // to their own WorkOS account, unverified, signs in as your user.
        if !profile.email_verified {
            return Ok(None);
        }
        User::first_where(User::email.eq(&profile.email)).await
    }

    async fn link(&mut self, profile: &Profile) -> laravel::Result<()> {
        update!(self {
            workos_id: profile.workos_id.clone(),
            avatar: profile.avatar_url.clone().unwrap_or_default(),
        })
        .await
    }
}
```

On the callback, the user with the WorkOS ID is updated; otherwise a user from `find_existing` is linked (its `workos_id` is written, so later sign-ins find it directly); otherwise a user is created and `UserRegistered` fires. `find_existing` defaults to `None`, like PHP, which never links. A user that `find_existing` returns but that is already linked to a different WorkOS user is refused (a `500`), never relinked. A WorkOS user whose email an existing user already has, but whom `find_existing` doesn't return (the email is unverified, or you don't link at all), isn't linked either: creating them breaks your unique `email` index, and the sign-in is refused with `laravel_workos::error::Error::UserConflict`, a `403`. No user is created and no one is signed in. To refuse a user on purpose (an invite-only app with no invite for the email), return `Err(laravel_workos::Refused::new("…").into())` from `create_from_profile`: a `403` on the callback (a field error with your message on the `signin` routes). On either refusal the WorkOS session the sign-in created is revoked.

**3. Our provider, next to your guard:**

```rust
use laravel_workos::WorkosServiceProvider;
use laravel_workos::store::ModelStore;

Application::configure()
    .with_auth(|auth, _| {
        auth.session::<model::Users<User>>(); // yours, unchanged
    })
    .with_providers(|providers| {
        providers.add(WorkosServiceProvider::<ModelStore<User>>::new());
    })
```

**4. A link to our login route** from your login page, such as "Sign in with WorkOS" pointing at `url::route(laravel_workos::routes::login, ())`. Your login page stays the app's login page: this setup doesn't mark ours. To make ours the login page instead, add `.with_auth(laravel_workos::auth::mark_login_page)` and drop your `#[auth::page(login)]`.

The provider checks at boot that a session guard logs in the store's user type, and fails with what to change otherwise (for example `WorkosServiceProvider::<WorkosApiStore>` next to a guard for your `User`). So a misconfigured app doesn't start, instead of failing after WorkOS has used up a login code.

Users who signed in with a password have no WorkOS session, so they have no `Member<User>`: `Option<Member<User>>` is `None`, and a `Member<User>` extractor answers `403`, JSON or not. They are logged in, so they aren't sent to the login page; a guest still is (or gets `401` for JSON). Authorize password users against `User` instead.

Take `Member<User>` as the extractor, not the framework's `Authenticated<Member<User>>` or `Auth<Member<User>>`, and call `member.authorize(..)` rather than `request.authorize::<Member<User>, ..>`. The framework's types ask for a guard that logs in `Member<User>`, and there is none. For a password user, or a guest, that fails, and the framework logs an error before our middleware turns it into the same `403` ([FW-14](https://github.com/LunaLabsCo/laravel-rust-workos/blob/main/docs/UPSTREAM.md) upstream). Our extractor checks for a member first, so it logs nothing.

The `Authenticatable` derive requires the `password` and `remember_token` columns (FW-7 upstream would lift that). An app with password login already has them.

### Routes

You get these routes, in the `web` group:

| Method | Path | Handler |
| --- | --- | --- |
| GET | `/workos/login` | `laravel_workos::routes::login`, marked as the app's login page by `with_workos` (see `WORKOS_MARK_LOGIN_PAGE`) |
| GET | `/workos/callback` | `laravel_workos::routes::callback` |
| POST | `/workos/logout` | `laravel_workos::routes::logout` (CSRF-protected, like any `web` POST) |

Guests that hit an `Authenticate` route are sent to the app's login page: `/workos/login` with `with_workos`, unless the app marks its own. After the callback the user lands on the page they tried to visit before `Authenticate` sent them to log in (Laravel's intended URL), else on the page they came from, else on `WORKOS_HOME`. Either page must be on the app's origin and look like a page the user meant: the callback skips the app root, our own login, callback and logout routes (the app's pages under our prefix are fine), `/login`, anything under `/.well-known/` (such as the JSON Chrome DevTools requests in the background) and paths ending in an asset or data extension (`.json`, `.js`, `.css`, `.map`, `.ico`, `.png`, `.svg` and the like). Logout ends the local session and then redirects to WorkOS's logout URL, which ends the WorkOS session and returns to `WORKOS_LOGOUT_REDIRECT`.

### Password reset (`signin`)

With the `signin` feature (0.2 work in progress), two more routes reset passwords through WorkOS. The app owns both pages; the routes follow Fortify's paths and fields.

| Method | Path | Handler |
| --- | --- | --- |
| POST | `/workos/forgot-password` (`email`) | `laravel_workos::routes::send_reset_link`, for guests (`RedirectIfAuthenticated`) |
| POST | `/workos/reset-password` (`token`, `password`, `password_confirmation`) | `laravel_workos::routes::reset_password` |

- **Forgot password** always answers `status = "We have emailed your password reset link."`, for an unknown email too, like Laravel Rust's password broker. A second link for the same email within a minute, or a seventh from one IP, is an `email` error ("Please wait before retrying."). JSON gets `200 {"message": …}`, like Fortify.
- **Reset** redirects to the login page (`WORKOS_SIGNIN_LOGIN_PAGE`, else `/login`) with `status = "Your password has been reset."`, without signing in. A wrong, used or expired token is an `email` error ("This password reset token is invalid."); WorkOS's password policy decides the rest, one `password` error per failed rule.
- **A reset ends every WorkOS session of the user.** A browser or device signed in as them is logged out at its next token refresh, so within the access token's lifetime (about five minutes), not at once.
- **The WorkOS dashboard must send reset links to your page**, whoever sends the email: *Applications → your application → Redirects → Password reset URL*, set to your reset page. WorkOS adds `?token=…`; the page posts it back as `token`. The default is hosted AuthKit's own page.
- **Who sends the email:** WorkOS, by default, in `WORKOS_LOCALE` (such as `pt-BR`). With `WORKOS_EMAILS=app`, turn the password reset email off in the dashboard (*Emails → Configuration*, which is per environment) and listen for `signin::PasswordResetLinkCreated { email, token, url }`. Its `url` is your reset page (`WORKOS_SIGNIN_RESET_PASSWORD_PAGE`, else `/reset-password`) with `?token=`; queue the mail with `mail::to(..).queue(..)`.
- **A signed-in member's "email me a reset link"** is your own handler calling `laravel_workos::signin::send_reset_link(&request, &member.email)`, which throttles the same way. `signin::reset_password(token, password)` is the other half.
- The messages are in `WorkosConfig.signin.messages` (`reset_link_sent`, `password_reset`, `reset_throttled`, `reset_token_invalid`) for `with_config`.
- `WORKOS_SIGNIN_ROUTES=false` or `WORKOS_SIGNIN_PASSWORD=false` leaves both routes out.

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
| `WORKOS_MARK_LOGIN_PAGE` | `true` | Mark our login route as the app's login page. It only has an effect with `with_workos` (or `laravel_workos::auth`, or `auth::mark_login_page`) **and** our routes registered. It does nothing in the provider-only setup, with `WORKOS_ROUTES=false`, or when the app already marks its own login page with `#[auth::page(login)]` (the app's wins). Set `false` when the app marks its page in a `with_auth` after `with_workos`, which would clash |
| `WORKOS_HOME` | `/` | Where the callback lands when there is no intended or previous page |
| `WORKOS_LOGOUT_REDIRECT` | none (WorkOS's dashboard default) | The `return_to` for WorkOS's logout URL |
| `WORKOS_USER_CACHE_TTL` | `300` | Seconds `WorkosApiStore` caches a user |
| `WORKOS_REFRESH_OUTAGE` | `logout` | `keep`: a WorkOS outage during a refresh answers `503` and keeps the session ([below](#sessions-refresh-and-logout)) |
| `WORKOS_LOGOUT` | `redirect` | `revoke`: logout revokes the WorkOS session with an API call and redirects straight to `WORKOS_LOGOUT_REDIRECT` (or `/`), never through WorkOS's domain. A failed revoke is logged; the local logout happens either way |
| `WORKOS_WEBHOOK_SECRET` | none | `webhooks` (v0.2): read and validated, unused in 0.1 |
| `WORKOS_WEBHOOK_PATH` | `/webhooks/workos` | `webhooks` (v0.2): read and validated, unused in 0.1 |
| `WORKOS_SYNC_DELETE` | `false` | `webhooks` (v0.2): read, unused in 0.1 |
| `WORKOS_COOKIE_PASSWORD` | none | `session-sealed` (v0.3): 64 hex characters; read and validated, unused in 0.1 |
| `WORKOS_COOKIE_PREVIOUS_PASSWORDS` | empty | `session-sealed` (v0.3): comma-separated; read and validated, unused in 0.1 |
| `WORKOS_COOKIE_NAME` | `wos-session` | `session-sealed` (v0.3): read and validated, unused in 0.1 |

Like the PHP package, missing credentials are reported when they are first needed (our login, callback and logout routes, a token refresh, or a `WorkosApiStore` cache miss), so the app and its existing tests run without them: guests and password users never touch the WorkOS client. A value that is set but malformed (a relative redirect URL, a bad prefix, a cookie password that isn't 64 hex characters) fails at boot.

## Policies and handlers

Handlers and policies take a `Member<U>`: your user plus the verified WorkOS claims of the session (organization, role, roles, permissions, session ID, impersonator). It derefs to `U`.

```rust
use laravel::auth::{Authorizable, policy};
use laravel_workos::Member;

#[policy]
impl ProjectPolicy {
    fn before(m: &Member<User>) -> Option<bool> { m.has_role("admin").then_some(true) }

    pub fn update(m: &Member<User>, p: &Project) -> bool {
        m.in_org(&p.org_id) && m.can_do("projects:update")
    }
}

async fn edit(member: Member<User>) -> laravel::Result<String> {
    let project = /* … */;
    member.authorize(ProjectPolicy::update, &project).await?;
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
| `ModelStore<M>` | `store-model` + a driver | your model `M` | Your own model, through your own guard. See [An app that already has login](#an-app-that-already-has-login). |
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

**A failed refresh logs the user out. By default this includes a WorkOS outage** (PHP behaviour). The middleware logs the user out, dispatches `SessionInvalidated`, and redirects to `/`. A request that expects JSON gets a `401` instead. Tokens that a refresh can't fix (an impersonator mismatch, an agent or widget token) log out directly, without a refresh.

**`WORKOS_REFRESH_OUTAGE=keep`** changes the outage case only. When the refresh fails because WorkOS is down (it answers `5xx` or `429`, times out, or can't be reached), the middleware keeps the session and its tokens and answers `503` for that request; the next request tries the refresh again. A refresh token WorkOS rejects (`invalid_grant`) still logs out. Use it when signed-in users shouldn't lose their session to a WorkOS outage; new sign-ins still need WorkOS.

> **`SESSION_DRIVER=cookie`:** the cookie driver puts the whole session, tokens included, in one cookie, which gets close to the browser's 4 KB limit. The provider logs a warning at boot. Use the file, database or redis session driver.

> **`SESSION_DRIVER=database` with `WorkosApiStore` or `MemoryStore`:** these stores' user IDs are WorkOS user IDs (`user_01…`), strings. The framework's `sessions` table (`laravel::session::table!()`) has a `BIGINT` `user_id`, which PostgreSQL and MySQL refuse a string for, so the session write after the callback fails with a `500` (sqlite accepts it, so tests on sqlite don't show it). Replace the macro with the migration it stands for, and make `user_id` a string, as the framework's session docs suggest for UUIDs:
>
> ```rust
> pub async fn migrate(tx: &mut AnyTransaction<'_>) -> laravel::Result<()> {
>     tx.schema()
>         .create("sessions", |table| {
>             table.string("id").primary();
>             table.string("user_id").nullable().index(); // was `big_integer`
>             table.string("ip_address").length(45).nullable();
>             table.text("user_agent").nullable();
>             table.long_text("payload");
>             table.timestamp("last_activity").index();
>         })
>         .await
> }
> ```
>
> On a table that already exists, change the column in a new migration (or recreate the table: sessions can be dropped). `DbStore` (`i64` IDs) and `ModelStore<User>` (your model's key) fit the framework's table as it is, and so does the PHP package, whose starter kit keeps local users with integer IDs.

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
- `TestWorkos::install(builder, &fake)`: makes the app use the fake. In a test body, `FakeWorkos::current().await` returns it.
- `sign_in(&app, "user_01")`: a real sign-in through our login and callback routes against the fake (it handles the OAuth `state`). Await it for the callback's response, and pass that to `.with_cookies_from(..)`.
- `TokenBuilder`: mints access tokens that pass the SDK's checks.
- `MemberBuilder`: builds a member for `acting_as(&member)`. Like `TokenBuilder`, `role(r)` also lists `r` in `roles`, and `roles([..])` sets an empty `role` to the first.
- `profile(workos_id, email)`: a test `Profile` with a verified email; `.unverified()` clears `email_verified`.
- `ActingAsMember::acting_as_member(&member)`: acts as the member *and* its user. Plain `acting_as(&member)` works on `web` routes, where our middleware copies the member's user to the session guard; `acting_as_member` also works outside the `web` group.
- `session_with_tokens(&tokens)`: exercises the real middleware.

```rust
use laravel_workos::testing::{ActingAsMember, FakeWorkos, MemberBuilder, TestWorkos, profile, sign_in};

fn create() -> Application {
    let fake = FakeWorkos::new("client_test").user(profile("user_01", "ada@example.com"));
    TestWorkos::install(app::configure(), &fake).create()
}

#[laravel::test(app = create)]
async fn signs_in(app: Application) {
    let signed_in = sign_in(&app, "user_01").await;
    app.get("/dashboard").with_cookies_from(&signed_in).await.assert_ok();
}

#[laravel::test(app = create)]
async fn members_reach_policies(app: Application) {
    let user = WorkosUser::from(&profile("user_01", "ada@example.com"));
    let member = MemberBuilder::new(user).org("org_acme").permissions(["projects:read"]).build();
    app.get("/orgs/org_acme/projects").acting_as(&member).await.assert_ok();
    app.get("/api/projects").acting_as_member(&member).await.assert_ok(); // outside `web`
}
```

Your app's existing tests don't need `WORKOS_*` values or the fake: guests and password users never reach the WorkOS client.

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
| `signin` | Your own sign-in screens over WorkOS User Management (enables `session-laravel`). **0.2 work in progress:** the core (`PendingSignIn`, `signin::props`, `SignInError`, `WORKOS_SIGNIN_*` config), the email-verification and magic-code steps, [password reset](#password-reset-signin), the `GET /workos/login` button allow-list, the callback's continuations and `POST /workos/organization`; password sign-in (`POST /workos/login`), and sign-up with WorkOS invitations (`POST /workos/register`, off by default; `signin::register`), and TOTP (`POST /workos/two-factor-challenge`); Radar comes next. Design: `docs/design/custom-signin.md` | no |
| `session-sealed` | Tokens in a sealed cookie; `with_workos_sealed()` | no (**v0.3, not implemented**) |
| `store-model` | `ModelStore<M>` over your own model; needs a driver | no |
| `webhooks` | `POST /webhooks/workos`, user sync, typed events, Events API poller | no (**v0.2, not implemented**) |

`session-laravel` needs a store. The features are additive: you can compile several stores, and you pick one by naming it.

### Not implemented yet

`session-sealed` and `webhooks` compile, so their planned API is visible on docs.rs, but their functions panic with `todo!()`. Don't enable them in an app yet. That includes the webhook sync of every store (`UserStore::apply`), `ModelStore`'s too. The account routes (email change, account deletion) and the `workos:cookie-password` and `workos:sync-events` commands are also planned for later releases.

## Differences from laravel/workos (PHP)

These are deliberate deviations from the PHP package:

- **The package registers the routes.** The PHP package ships request classes that the app wires into its own routes. Here the provider registers login, callback and logout under `WORKOS_PREFIX`. Use `WORKOS_ROUTES=false` to opt out, or `WORKOS_MARK_LOGIN_PAGE=false` to keep your own login page.
- **The session middleware covers the whole `web` group.** PHP's `ValidateSessionWithWorkOS` is opt-in per route. Because ours runs everywhere, a session without WorkOS tokens (a guest, or a user signed in another way) passes through instead of being logged out.
- **Roles and permissions reach policies through `Member<U>`.** PHP has no roles support. The claims come only from the access token, as in PHP. There is no organization switching and no `RequireOrganization` middleware: the organization is optional, and each policy decides.
- **Refresh is single-flight per refresh token, within a process.** PHP refreshes in each request independently, and since WorkOS refresh tokens are single-use, two concurrent refreshes would likely log one request out; here they share one WorkOS call.
- **The callback returns to the intended URL first, then to a previous URL that looks like a page.** PHP redirects to `URL::previous()` unchecked. The session records any `GET` to a matched route as the previous URL, the app's fallback route included, so after a background request (Chrome DevTools fetches `/.well-known/appspecific/com.chrome.devtools.json`) PHP sends the user to a 404 or a JSON file. Here both URLs must be same-origin, and the callback skips the app root, our own login, callback and logout routes (the app's pages under our prefix are fine), `/login`, `/.well-known/` and asset or data paths, landing on `WORKOS_HOME` instead.
- **A failed refresh that expects JSON gets a `401`.** Other requests are redirected to `/`, like PHP.
- **A guest authorizing against `Member<U>` gets `403`, not `500`.** This applies on `web` routes only, where our middleware runs.
- **A logged-in user without a WorkOS session gets `403` from the `Member<U>` extractor.** That covers a password user next to `ModelStore`. PHP's `ValidateSessionWithWorkOS` logs such a session out and redirects to `/`; ours can't, because it runs on the whole `web` group (see above). A guest gets the login redirect, or `401` for JSON.
- **A WorkOS user whose email a local user already has gets `403` (`Error::UserConflict`) with `ModelStore`.** PHP's default `createUsing` creates the user without checking, so the database's unique-index error reaches the app instead.
- **Error statuses for WorkOS failures:** when WorkOS answers a server-side call with a 4xx (such as a bad API key), the response is a `500`, because the browser didn't cause it. A `429` from WorkOS becomes a `503`, and an outage or a timeout becomes a `502`, `503` or `504`. A callback code that WorkOS rejects is a `400`, and a bad or missing login state is a `403`, like PHP.
- **`ModelStore` links existing users only through a hook, and writes the link.** PHP finds by `workos_id` and otherwise creates, unless the app passes its own `findUsing`. Here `WorkosModel::find_existing` (default `None`) can return an existing user, such as one with the same verified email; the store then calls `WorkosModel::link`, which writes `workos_id`, so later sign-ins find the user by WorkOS ID instead of matching again. A user already linked to another WorkOS user is refused. Creating is the app's `WorkosModel::create_from_profile`, where PHP has a default (`createUsing` sets name, email, `email_verified_at`, `workos_id` and avatar): the README example does the same. `update_from_profile` defaults to doing nothing, where PHP's `updateUsing` sets the avatar; the README example overrides it to match PHP.
- **The provider fails at boot when no session guard logs in the store's user.** PHP only fails at the callback.
- **An app's own login page wins.** When the app marks its own login page, `with_workos` doesn't mark ours, whatever `WORKOS_MARK_LOGIN_PAGE` says.
- **`WorkosApiStore` has no PHP counterpart.** It has no table, so "first sign-in" is tracked with a cache marker (see above). `DbStore` matches PHP's columns and its create and update rules.
- **User names skip blank parts.** A user with no first or last name gets no name. PHP joins the raw values, which gives `" "`.
- **The tokens are kept under one `workos` session key.** PHP keeps them in separate `workos_access_token` and `workos_refresh_token` keys, so sessions don't carry over between a PHP and a Rust app.
- **The erased request user survives a same-request logout.** After the middleware logs a user out, `request.authenticated()` is still `true` for the rest of that request. This only affects `Throttle` keys and `current_password`.

## Compatibility

| laravel-rust-workos | laravel-rust | workos | MSRV |
| --- | --- | --- | --- |
| 0.1 | =0.2.0 | =3.7.0 | 1.99 |

The crate uses hidden framework APIs (`laravel-rust-http`'s `RequestUser::insert` and auth `Registry`, `AuthConfig::__page`, `AuthConfig`'s `Debug` output, and `laravel::model::__query` for `ModelStore`), so it pins Laravel Rust exactly. Every framework release needs a release of this crate. The upstream changes that would remove these workarounds are listed in [`docs/UPSTREAM.md`](https://github.com/LunaLabsCo/laravel-rust-workos/blob/main/docs/UPSTREAM.md).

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
