# laravel-rust-workos

[WorkOS AuthKit](https://workos.com/docs/user-management) for [Laravel Rust](https://github.com/laravel/rust-framework): login, sessions, organization roles and permissions, and user sync.

> **Unaffiliated community package.** This crate is not made, endorsed or supported by Laravel or WorkOS. The `laravel-rust-` prefix follows the framework's naming so the crate is easy to find; it doesn't make the crate official. It follows the PHP [`laravel/workos`](https://github.com/laravel/workos) package wherever Rust and Laravel Rust allow; [Differences from laravel/workos](#differences-from-laravelworkos-php) lists where it doesn't.

**Status: 0.1, plus `ModelStore` and [your own sign-in screens](#your-own-sign-in-screens-signin) (unreleased).** AuthKit login, the session-laravel mode, the memory, WorkOS API, database and model stores, roles and permissions in policies, custom sign-in screens over WorkOS User Management (`signin`), and the testing kit are implemented. Sealed-cookie sessions and webhooks are planned for 0.2 and 0.3: their features compile but [aren't implemented yet](#not-implemented-yet).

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
| `WORKOS_SIGNIN_*`, `WORKOS_EMAILS`, `WORKOS_LOCALE` | | `signin`: see [Sign-in settings](#sign-in-settings) |

Like the PHP package, missing credentials are reported when they are first needed (our login, callback and logout routes, a token refresh, or a `WorkosApiStore` cache miss), so the app and its existing tests run without them: guests and password users never touch the WorkOS client. A value that is set but malformed (a relative redirect URL, a bad prefix, a cookie password that isn't 64 hex characters) fails at boot.

## Your own sign-in screens (`signin`)

With the `signin` feature (0.2, unreleased), your app renders its own sign-in, sign-up, reset and code pages, and WorkOS User Management stays behind them. The split is Fortify's: the crate owns the `POST` routes and the step logic, the app owns every page, its copy and its styling. Every sign-in ends the way the AuthKit callback does (the store sync, `UserRegistered`, the session login, `SignedIn`), so `Member<U>`, policies, refresh and logout don't change.

```toml
laravel-rust-workos = { version = "0.1", features = ["signin"] }
```

The design, with what each measurement on WorkOS changed, is [`docs/design/custom-signin.md`](https://github.com/LunaLabsCo/laravel-rust-workos/blob/main/docs/design/custom-signin.md).

### One page, every step

A sign-in can take more than one step: WorkOS may want the email verified, a TOTP code, an organization picked, or a Radar code first. The crate keeps that pending sign-in in the session and sends the visitor to the step's page, which is your login page unless you name another (see [Settings](#sign-in-settings)). So the smallest app has one page that switches on the step:

```rust
use laravel::auth;
use laravel::http::Request;
use laravel::inertia::{self, Page};
use laravel_workos::signin::{self, PendingSignIn};

#[auth::page(login)] // where `Authenticate` sends guests: your page, not ours
async fn login(pending: Option<PendingSignIn>, request: Request) -> laravel::Result<Page> {
    let props = signin::props(&request, pending.as_ref()).await?;
    Ok(inertia::render("Auth/Login", props)) // the page switches on `props.step`
}
```

Register it at `/login` (or set `WORKOS_SIGNIN_LOGIN_PAGE`). [`examples/demo`](https://github.com/LunaLabsCo/laravel-rust-workos/tree/main/examples/demo) does the same with plain HTML from one handler, next to hosted AuthKit, and its test signs in with a password, verifies the email and answers a TOTP challenge against `FakeWorkos`.

`signin::props` returns the props contract, a `Serialize` struct (snapshot-tested, so it stays stable). The pending token is never in it:

```json
{
  "step": "two-factor-enrol",
  "email": "ada@example.com",
  "expires_at": 1765190000,
  "factors": [],
  "organizations": [],
  "totp": { "qr_code": "data:image/png;base64,…", "secret": "JBSW…", "uri": "otpauth://…" },
  "methods": { "password": true, "magic_code": true, "register": false, "reset_password": true,
               "providers": ["authkit", "GoogleOAuth"], "sso": false },
  "auth_methods": null
}
```

| `step` | What the page shows | Form | Props it reads |
| --- | --- | --- | --- |
| `null` | Email and password; the buttons `methods` allows | `POST /workos/login` (`email`, `password`); the buttons are links to `GET /workos/login?provider=…` | `methods`, `auth_methods` |
| `verify-email` | "We sent a code to …", a code field, "send a new code" | `POST /workos/email/verify` (`code`); `POST /workos/email/verification-notification` | `email`, `expires_at` |
| `magic-code` | A code field | `POST /workos/magic-code/verify` (`code`) | `email` |
| `two-factor` | A code field for the authenticator app | `POST /workos/two-factor-challenge` (`code`) | `factors` |
| `two-factor-enrol` | The QR code and the secret, then a code field | `POST /workos/two-factor-challenge` (`code`) | `totp` |
| `organization` | The user's organizations | `POST /workos/organization` (`organization_id`) | `organizations` |
| `radar` | "We sent a code to …" (Radar emails it; there is no resend) | `POST /workos/radar-challenge` (`code`) | `email` |

Every step also offers "use another account": `DELETE /workos/pending` (a form with `_method=DELETE`), which forgets the pending sign-in.

- `Option<PendingSignIn>` is `None` when nothing is pending. A required `PendingSignIn` redirects to the login page instead.
- A pending sign-in lasts 15 minutes, as WorkOS's codes do; sending a new verification code restarts them. There is one per session: a new attempt replaces it.
- The 3rd wrong code ends the sign-in (WorkOS refuses the pending sign-in after 3), and the visitor starts again on the login page with "Too many attempts. Please start again."
- `totp` is only there on `two-factor-enrol`. The first `signin::props` on that step enrols the factor at WorkOS (with `APP_NAME` as the issuer) and keeps it, so a reload shows the same QR code.
- `auth_methods` is set after `organization_authentication_methods_required` (the user's organization allows other methods only): draw only the buttons it allows.
- There is no `remember` checkbox: the framework's remember cookie would bring a user back without WorkOS tokens. WorkOS's session lifetime (a dashboard setting) governs.

### Sign-in routes

The provider registers them in the `web` group, under `WORKOS_SIGNIN_PREFIX` (default `WORKOS_PREFIX`, `/workos`). Paths and fields follow Fortify. All except `/reset-password` and `DELETE /pending` are for guests (`RedirectIfAuthenticated`). Every `POST` is CSRF-protected like any `web` route.

| Method | Path | Handler (`laravel_workos::routes::…`) | Fields | On by default |
| --- | --- | --- | --- | --- |
| GET | `/workos/login` | `login` | `provider`, `connection_id`, `organization_id`, `login_hint`, `invitation_token`, … | yes (hosted AuthKit, and the buttons below) |
| POST | `/workos/login` | `password_login` | `email`, `password`, `invitation_token?`, `signals_id?` | yes (`WORKOS_SIGNIN_PASSWORD`) |
| POST | `/workos/register` | `sign_up` | `email`, `password`, `password_confirmation`, `first_name?`, `last_name?`, `invitation_token?`, `signals_id?` | no (`WORKOS_SIGNIN_REGISTER`, or `WORKOS_SIGNIN_INVITATIONS` for invitation sign-up only) |
| POST | `/workos/magic-code` | `send_magic_code` | `email`, `invitation_token?`, `signals_id?` | no (`WORKOS_SIGNIN_MAGIC_CODE`) |
| POST | `/workos/magic-code/verify` | `verify_magic_code` | `code` | no (`WORKOS_SIGNIN_MAGIC_CODE`) |
| POST | `/workos/email/verify` | `verify_email` | `code` | yes |
| POST | `/workos/email/verification-notification` | `resend_verification` | none | yes |
| POST | `/workos/two-factor-challenge` | `two_factor_challenge` | `code` | yes |
| POST | `/workos/organization` | `select_organization` | `organization_id` | yes |
| POST | `/workos/radar-challenge` | `radar_challenge` | `code` | yes |
| DELETE | `/workos/pending` | `forget_pending` | none | yes |
| POST | `/workos/forgot-password` | `send_reset_link` | `email` | yes (`WORKOS_SIGNIN_PASSWORD`) |
| POST | `/workos/reset-password` | `reset_password` | `token`, `password`, `password_confirmation` | yes (`WORKOS_SIGNIN_PASSWORD`) |

Throttles, each a field error with Breeze's "Too many login attempts. Please try again in N seconds." rather than a `429` page:

| Route | Limit |
| --- | --- |
| `POST /login` | 5 failed attempts a minute per email and IP (Breeze's `login` limiter) |
| `POST /register` | 5 a minute per IP |
| `POST /magic-code` | 1 a minute per email, 6 per IP |
| `POST /email/verification-notification` | 1 a minute per user |
| `POST /two-factor-challenge`, `/radar-challenge` | 5 codes a minute per email (Fortify's `two-factor` limiter) |
| `POST /forgot-password` | 1 a minute per email, 6 per IP ("Please wait before retrying.") |

WorkOS sees your server's IP, not the visitor's, so these limits are yours; WorkOS's own `429`s answer the same way.

### Answers: forms, Inertia and JSON

Each route answers the way the framework answers a validated form:

| Request | Signed in | Next step | Error |
| --- | --- | --- | --- |
| A plain form | Redirect to the intended page, else `WORKOS_HOME` | Redirect to the step's page | Redirect back with `errors` flashed (under `errors.{form}.{field}`) and the old input, never the password |
| Inertia | The same redirects; Inertia follows them | The same | The same; the framework shares `errors` as a prop |
| JSON (`expects_json()`) | `200 {"next": null, "redirect": url}` (`201` from `/register`) | `200 {"next": "<step>", …props}` | `422 {message, errors}` |

And the special cases:

- **A request for another step** (a code posted while the sign-in waits for an organization) redirects to that step's page; JSON gets `409 {"message", "next": "<step>"}`. With nothing pending (or expired), the login page with "Your sign-in expired. Please start again."
- **`sso_required`** (the email's domain must use SSO): a login through the connection WorkOS names, with `login_hint`. Inertia gets the `409` location; JSON `200 {"next": "sso", "redirect": url}`.
- **`organization_authentication_methods_required`**: the login page with an `email` error and `auth_methods` for the props. JSON gets `422 {message, errors, "next": "methods", auth_methods}`.
- **A Radar block** (`policy_denied`): the login page with "We couldn't sign you in. Please contact support." The block is logged with its `radar_detection_id`.
- **Status messages:** `POST /magic-code` flashes `status = "We sent a code to your email."` (for an unknown email too, so the form can't tell accounts apart); the resend flashes Fortify's `status = "verification-link-sent"` (JSON `202`); forgot and reset flash their `status` (JSON `200 {"message"}`); `DELETE /pending` answers `303` to the login page (JSON `204`).
- **Your store refuses the user** (`laravel_workos::Refused` from `WorkosModel::create_from_profile`): an `email` error with your message, and the WorkOS session the sign-in created is revoked.
- **WorkOS is down, or answers a 4xx that isn't the visitor's doing** (a bad API key): the crate's usual `5xx`, as on the callback.

### The library calls

The routes are thin: each validates, throttles, checks the step and calls a function in `laravel_workos::signin` that you can call from your own handlers too. The sign-in calls return `Result<Outcome, SignInError>`; the reset pair returns `Result<_, SignInError>`:

| Call | Route it backs |
| --- | --- |
| `signin::password(request, email, password)` | `POST /login` |
| `signin::register(request, email, password)` (`.first_name`, `.last_name`, `.email_verified()`) | `POST /register` |
| `signin::send_magic_code(request, email)`, `signin::magic_code(request, code)` | `POST /magic-code`, `/magic-code/verify` |
| `signin::verify_email(request, code)` | `POST /email/verify` |
| `signin::two_factor(request, code)` | `POST /two-factor-challenge` |
| `signin::select_organization(request, organization_id)` | `POST /organization` |
| `signin::radar_challenge(request, code)` | `POST /radar-challenge` |
| `signin::send_reset_link(&request, email)`, `signin::reset_password(token, password)` | `POST /forgot-password`, `/reset-password` |
| `signin::create_password_reset(email)` | none: a reset link without a request (a console command, a job), unthrottled |
| `signin::invitation(token)` | none: reads a WorkOS invitation for your invite page |

`password`, `register` and `send_magic_code` also take `.invitation_token(..)`, `.signals_id(..)` (Radar) and `.return_to(url)`. They take the `Request` by value; get your validated input with `ValidRequest::into_parts`.

`Outcome` is `SignedIn(Done)` or `Pending(Next)` (`#[non_exhaustive]`, so end a `match` with `other => other.into_response()`). Each answers with `into_response()`, forms, Inertia and JSON alike: the call reads what the request expects before it takes it. `Next::step()`, `pending()` and `page()` describe the next step. `SignInError` turns into the same field errors as the routes with `?`; `ends_pending()` says whether the pending sign-in is gone (the 3rd wrong code, an expired sign-in, a Radar block). `sso_required` and auth methods come back as `SignInError::SsoRequired` and `AuthMethodsRequired`, for your handler to decide.

**`return_to` keeps your own step.** A pending step (MFA, Radar) finishes on the crate's route, outside your handler. With `.return_to(your_page)`, it lands back on your page, which now sees a signed-in user and does its own work, such as claiming an invite. Your form data is never carried through a step, so create the account first and do the domain step after:

```rust
use laravel::http::{Request, Response};
use laravel::validation::ValidRequest;
use laravel_workos::signin;

// Your invite page's form: your signed link proved the invitee owns the address.
async fn accept_invite(valid: ValidRequest<AcceptInvite>) -> laravel::Result<Response> {
    let (input, request) = valid.into_parts();
    let invite_page = format!("/invites/{}", input.invite_id);
    let outcome = signin::register(request, &input.email, &input.password)
        .first_name(input.first_name)
        .email_verified() // you vouch for the address: no verify-email step (never from a route)
        .return_to(invite_page) // where this call and any later step land
        .await?;
    Ok(outcome.into_response())
}
```

`return_to` must be on your app's origin (another origin is a `500`, your bug, before WorkOS is called). Without it, a sign-in lands on the intended page, else `WORKOS_HOME`, like Breeze's `redirect()->intended(..)`.

### Sign-up, magic codes and invitations

- **Sign-up and magic codes are off by default.** Both are API-key calls (`create_user`, `magic_auth`), and WorkOS doesn't say the dashboard's "Sign up" setting stops them, so the crate offers neither unless you turn it on. **A magic code signs up:** while sign-up is allowed, `POST /magic-code` for an unknown email creates the WorkOS user when the code is sent, whether or not the code is ever entered. The code also proves the address, so an unverified user who enters one is verified and gets no `verify-email` step. A taken email is "The email has already been taken." (Breeze's `unique`: sign-up can't hide that an account exists). WorkOS's password policy decides strength: each failed rule is a `password` error with WorkOS's message. There are no local rules.
- **WorkOS invitations** (`WORKOS_SIGNIN_INVITATIONS=true`): `POST /login`, `/register` and `/magic-code` take an `invitation_token`, which is checked first (pending, and for the email typed). WorkOS creates the invited user when it sends the invitation, so invitation sign-up sets that user's password; it never replaces a verified account's password (that's "email taken": sign in with the token instead). `GET /workos/login?invitation_token=` passes the token to AuthKit or the provider, and looks the invitation up for the event (six lookups a minute per IP; past that, or for a token that doesn't look up, the token still goes through, without the event). Either way, `signin::InvitationAccepted { invitation_id, organization_id, workos_id, user_id }` fires after `SignedIn` for the invited email, also when a step comes between. The membership's role reaches `Member::role()` through the token's claims.
- **The invite page:** the dashboard's invitation URL opens it with `?invitation_token=`; `signin::invitation(token)` returns the email (to prefill) and the organization.
- **App-vouched sign-up** (`signin::register(..).email_verified()`) is library-only: a route must never let a visitor claim an address unverified.
- **Your own `create_user` calls** (an import from a password table, a console command) go through the SDK (`workos.client().user_management().create_user(..)`). Tell WorkOS's refusals apart with `laravel_workos::ApiErrorKind::of(&error)`: `EmailTaken` (WorkOS's `email_not_available` inside `user_creation_error`, or `email_already_in_use`), `InvalidEmail`, `WeakPassword` or `Other`. It needs no feature, and `SignInError::EmailTaken` uses the same codes. Classify the SDK's error itself: converting it into `laravel_workos::Error` keeps only the top-level `user_creation_error`.

### Password reset

The app owns both pages: the "forgot password" form, and the reset page your emails link to (`WORKOS_SIGNIN_RESET_PASSWORD_PAGE`, else `/reset-password`), which reads `?token=` and posts it back as `token`.

- **Forgot password** always answers "We have emailed your password reset link.", for an unknown email too, like Laravel Rust's password broker. JSON gets `200 {"message": …}`, like Fortify.
- **Reset** redirects to the login page with "Your password has been reset.", without signing in. A wrong, used or expired token is an `email` error ("This password reset token is invalid.").
- **A reset ends every WorkOS session of the user.** A browser signed in as them is logged out at its next token refresh, so within the access token's lifetime (about five minutes), not at once.
- **A signed-in member's "email me a reset link"** is your own handler calling `signin::send_reset_link(&request, &member.email)`, which throttles the same way.
- **Without a request**, such as a console command that creates an account and sends its "set your password" link, call `signin::create_password_reset(email)` (PHP's `createPasswordReset`). WorkOS emails the link, or `WORKOS_EMAILS=app` dispatches `PasswordResetLinkCreated`, as for the route. It returns `Some(PasswordReset { email, workos_id, token, url })`, or `None` when WorkOS has no user with the email. It isn't throttled, so don't put it behind anything a visitor can trigger.

### Radar

WorkOS Radar for the API is a preview (ask WorkOS support). Every call sends the visitor's IP (`request.ip()`: set `TRUSTED_PROXIES` behind a proxy) and user agent. Forms that load Radar's browser package post its `signals_id`, which `POST /login`, `/register` and `/magic-code` pass on. A `radar_email_challenge` is step `radar`; a block (`policy_denied`) is the generic refusal above. Radar's SMS challenge (sign-up only) isn't supported.

### Who sends the emails

`WORKOS_EMAILS=workos` (default): WorkOS sends the magic-code, verification and reset emails, in `WORKOS_LOCALE` (such as `pt-BR`). With `WORKOS_EMAILS=app`, turn the matching types off in the dashboard and send your own from these events (`mail::to(..).queue(..)` in the listener):

| Email | Event (`laravel_workos::signin::…`) |
| --- | --- |
| Magic code | `MagicCodeCreated { email, code, expires_at, workos_id }` |
| Password reset | `PasswordResetLinkCreated { email, token, url }` (`url` is your reset page with `?token=`) |
| Email verification | none: keep WorkOS's verification email on. A resend creates a new code that no API call returns, so the app couldn't mail it |
| Radar code | none: WorkOS always sends it |

The dashboard setting is per environment, so it changes hosted AuthKit's emails too, and the crate can't read it: if the two disagree, users get two emails or none.

### Next to hosted AuthKit and `ModelStore`

- **Hosted AuthKit stays.** `GET /workos/login` still redirects to AuthKit, and both ways share the callback, the session, the middleware and logout. Mark your own page `#[auth::page(login)]` so `Authenticate` sends guests there (yours wins over ours). Set `WORKOS_SIGNIN_PROVIDERS` without `authkit` to turn the hosted page off; `GET /workos/login` then serves only your buttons.
- **OAuth and SSO buttons** are links to `GET /workos/login` with `?provider=GoogleOAuth` (from `WORKOS_SIGNIN_PROVIDERS`), or `?connection_id=` / `?organization_id=` (direct SSO, with `WORKOS_SIGNIN_SSO=true`). Anything not allowed is a `404`, so a crafted link can't pick another connection. If WorkOS answers the code with a step (a Google user whose email isn't verified), the callback starts that step on your page instead of failing.
- **`ModelStore` and the other stores** work unchanged: every sign-in runs the callback's store sync (`find_existing`, `link`, `create_from_profile`, the `UserConflict` rule). `create_from_profile` may refuse with `Refused` (an invite-only app), which the sign-in routes show as an `email` error. Your password users keep their own login.
- **`WORKOS_LOGOUT=revoke`** ends the WorkOS session with an API call, so a custom-UI app never shows WorkOS's domain, not even on logout.

### Sign-in settings

| Env var | Default | Meaning |
| --- | --- | --- |
| `WORKOS_SIGNIN_ROUTES` | `true` | `false` keeps the library calls but registers no sign-in routes |
| `WORKOS_SIGNIN_PREFIX` | `WORKOS_PREFIX` | The sign-in routes' prefix |
| `WORKOS_SIGNIN_PASSWORD` | `true` | `POST /login`, `/forgot-password` and `/reset-password` |
| `WORKOS_SIGNIN_REGISTER` | `false` | `POST /register` |
| `WORKOS_SIGNIN_MAGIC_CODE` | `false` | `POST /magic-code` and `/magic-code/verify` |
| `WORKOS_SIGNIN_INVITATIONS` | `false` | Accept `invitation_token`; `/register` with one even when sign-up is off |
| `WORKOS_SIGNIN_PROVIDERS` | `authkit` | Comma-separated `provider` values `GET /workos/login` accepts, such as `authkit,GoogleOAuth` |
| `WORKOS_SIGNIN_SSO` | `false` | Direct SSO links (`?connection_id=`, and `?organization_id=` without AuthKit) |
| `WORKOS_EMAILS` | `workos` | `app`: you send the emails ([above](#who-sends-the-emails)) |
| `WORKOS_LOCALE` | none | The language of WorkOS's emails, such as `pt-BR` |
| `WORKOS_SIGNIN_LOGIN_PAGE` | `/login` | Your login page: errors without a step, an expired sign-in, "use another account" |
| `WORKOS_SIGNIN_VERIFY_EMAIL_PAGE`, `_MAGIC_CODE_PAGE`, `_TWO_FACTOR_PAGE`, `_ORGANIZATION_PAGE`, `_RADAR_PAGE` | the login page | Each step's page |
| `WORKOS_SIGNIN_RESET_PASSWORD_PAGE` | `/reset-password` | Your reset page, for the links in `PasswordResetLinkCreated` |

The messages are English Laravel defaults (`auth.failed`, `passwords.sent`, `validation.required`, …). Laravel Rust 0.2 has no lang files or translator, so the sign-in routes take every message from `WorkosConfig.signin.messages`, input validation included. Set them with `with_config`, for example in Portuguese:

```rust
Application::configure()
    .with_config(|config, _| {
        let messages = &mut config.section_mut::<WorkosConfig>().signin.messages;
        messages.failed = "Essas credenciais não correspondem aos nossos registros.".into();
        messages.required = "O campo :attribute é obrigatório.".into(); // validation.required
        messages.email = "O campo :attribute deve ser um e-mail válido.".into(); // validation.email
        messages.confirmed = "A confirmação de :attribute não confere.".into(); // validation.confirmed
        messages.attributes.insert("password".into(), "senha".into()); // validation.attributes
        // WorkOS's password rules, by WorkOS's code; `:min` is the policy's minimum length.
        messages.password_rules.insert(
            "password_too_short".into(),
            "A senha precisa ter pelo menos :min caracteres.".into(),
        );
        messages.password_rules.insert("password_too_weak".into(), "Escolha uma senha mais forte.".into());
    })
```

A password rule without a template keeps WorkOS's English message. In your own handler, `SignInError::WeakPassword(rules)` gives each `signin::FailedPasswordRule { code, message, minimum_length }`.

### The WorkOS dashboard

The crate can't read or change these settings. For each environment (staging and production):

1. **Applications → your application → Redirects:**
   - The **redirect URI** is `WORKOS_REDIRECT_URL` (the callback): the OAuth and SSO buttons and hosted AuthKit come back through it.
   - The **password reset URL** is your reset page (it reads `?token=`). The default is hosted AuthKit's page, which WorkOS's own reset email links to otherwise.
   - The **user invitation URL** is your invite page (it reads `?invitation_token=`), if you use WorkOS invitations. The default is AuthKit's.
   - The **sign-out redirect** is `WORKOS_LOGOUT_REDIRECT`, unless you use `WORKOS_LOGOUT=revoke`.
2. **Authentication:** email and password on (otherwise `POST /login` answers "This sign-in method isn't available."). **Magic Auth** on if you set `WORKOS_SIGNIN_MAGIC_CODE=true`: while it's off, WorkOS refuses every code, but the form still answers "sent" (so it can't tell accounts apart), and the crate logs a warning.
3. **The "Sign up" setting**, also under Authentication: while it's on, `create_user` and a magic code for an unknown email both create the user (measured). Whether turning it off stops these API-key calls isn't measured yet, so for an invite-only app keep `WORKOS_SIGNIN_REGISTER` and `WORKOS_SIGNIN_MAGIC_CODE` off rather than rely on it.
4. **Multi-factor auth** (Authentication → Features → Multi-factor auth): when it's required, a user without a factor gets step `two-factor-enrol` and one with a factor gets `two-factor`. TOTP only.
5. **Emails → Configuration:** per environment, and it must match `WORKOS_EMAILS` ([above](#who-sends-the-emails)). The language follows `WORKOS_LOCALE`.
6. **Social providers** you list in `WORKOS_SIGNIN_PROVIDERS` must be set up under Authentication, and SSO connections under the organization.
7. **Radar for the API:** ask WorkOS support to enable the preview. It starts in log mode.

Staging tip: an SSO connection on a domain answers `sso_required` for every email on that domain, known or not, so test with addresses on another one.

### Testing a custom sign-in

The `testing` feature's `FakeWorkos` serves every grant and call above, with deterministic codes (`123456` unless you queue another with `next_code`):

- **Users:** `FakeWorkos::user_with_password(profile(..), "secret")`; `profile(..).unverified()` gets the verify-email step first on a password sign-in; a magic code verifies the email instead. An unknown email and a wrong password both get `invalid_credentials`, as on WorkOS. A magic code for an unknown email creates the user, as WorkOS does while sign-up is allowed; queue a refusal with `reply_once` to test the other case.
- **Steps:** `next_password_grant`, `next_code_exchange`, `next_email_verification` and `next_organization_selection` queue what the next grant answers instead of tokens, with `testing::Continue`: `VerifyEmail`, `TwoFactor`, `TwoFactorEnrol`, `Radar`, `PolicyDenied`, `SsoRequired(ids)`, `AuthMethods(..)` or `PendingExpired`. `organizations(workos_id, [..])` makes a user pick one. The TOTP grant takes `123456`.
- **What the emails held:** `last_verification_code(email)`, `last_magic_code(email)`, `last_radar_code(email)`, `last_password_reset(email)` (`{token, url}`).
- **Invitations:** `invite(email)` and `invite_to(email, org, role)` return a token and create the invited user, as WorkOS does; `invitation_accepted(token)`, `stale_invitations()`.
- **Anything else once:** `reply_once(Method::POST, "/user_management/authenticate", 429, json!({…}))`, for a rate limit, an outage or a body the fake doesn't model.
- **Passwords:** `create_user` keeps the `password` (`password_of(id)`), or the `password_hash` and `password_hash_type` of an import (`password_hash_of(id)`). A `bcrypt` hash, Laravel's `$2y$` included, signs in with the original password; other types are recorded but never match. A confirmed reset sets the new password, and the old one stops working.
- **Helpers:** `sign_in_with_password(&app, email, password)` posts the real form; `PendingBuilder::new(Step::TwoFactor, email)….session()` seeds a pending sign-in for a page test (`app.get("/login").with_session(..)`).

```rust
use laravel_workos::testing::{Continue, FakeWorkos, TestWorkos, profile};

fn create() -> Application {
    let fake = FakeWorkos::new("client_test")
        .user_with_password(profile("user_ada", "ada@example.net").unverified(), "secret");
    TestWorkos::install(app::configure(), &fake).create()
}

#[laravel::test(app = create)]
async fn verifies_the_email_then_asks_for_totp(app: Application) {
    let fake = FakeWorkos::current().await;
    fake.next_email_verification(Continue::TwoFactor);

    let at_verify = app.post("/workos/login")
        .form([("email", "ada@example.net"), ("password", "secret")]).await;
    let code = fake.last_verification_code("ada@example.net").unwrap();
    let at_totp = app.post("/workos/email/verify")
        .with_cookies_from(&at_verify).form([("code", code.as_str())]).await;
    let signed_in = app.post("/workos/two-factor-challenge")
        .with_cookies_from(&at_totp).form([("code", "123456")]).await;
    signed_in.assert_authenticated();
}
```

### Not measured against WorkOS yet

A live run against WorkOS staging measured password sign-in, email verification, magic codes, sign-up, invitations, password reset, TOTP enrolment and challenges, organization selection and `sso_required` ([docs/research/live-signin.md](docs/research/live-signin.md)); `FakeWorkos` answers as staging did. Still tested against the fake only: the "Sign up" setting turned off, `organization_authentication_methods_required` (needs an organization policy), a full SSO round trip, Radar (a preview, not active without WorkOS support), invitations through hosted AuthKit, the emails themselves, and what WorkOS sends when an email type is off.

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
| `SignedIn` | The callback or a sign-in route signed a user in |
| `SignedOut` | Our logout route signed a user out |
| `SessionRefreshed` | The middleware refreshed a session (once per WorkOS call) |
| `SessionInvalidated` | The middleware logged a user out (rejected token or failed refresh) |
| `UserRegistered` | The callback created a local user for a first-time WorkOS user (PHP fires `Registered`) |
| `signin::InvitationAccepted` | A sign-in that carried a WorkOS invitation finished, for the invited email (`signin`) |
| `signin::MagicCodeCreated` | A magic code was created, for your mailer with `WORKOS_EMAILS=app` (`signin`) |
| `signin::PasswordResetLinkCreated` | A reset link was created, for your mailer with `WORKOS_EMAILS=app` (`signin`) |

Listen with `app.events().listen(|event: Event<SignedIn>| async move { … })`.

## Testing

The `testing` feature (use it in `[dev-dependencies]`) has these helpers:

- `FakeWorkos`: an in-process WorkOS that serves JWKS, code and refresh grants, users, events and session revocation, and records every request: `requests()`, `count(method, path)`, `assert_called(method, path)` and `assert_not_called(method, path)`.
- `TestWorkos::install(builder, &fake)`: makes the app use the fake. In a test body, `FakeWorkos::current().await` returns it.
- `sign_in(&app, "user_01")`: a real sign-in through our login and callback routes against the fake (it handles the OAuth `state`). Await it for the callback's response, and pass that to `.with_cookies_from(..)`.
- `TokenBuilder`: mints access tokens that pass the SDK's checks.
- `MemberBuilder`: builds a member for `acting_as(&member)`. Like `TokenBuilder`, `role(r)` also lists `r` in `roles`, and `roles([..])` sets an empty `role` to the first.
- `profile(workos_id, email)`: a test `Profile` with a verified email; `.unverified()` clears `email_verified`.
- `ActingAsMember::acting_as_member(&member)`: acts as the member *and* its user. Plain `acting_as(&member)` works on `web` routes, where our middleware copies the member's user to the session guard; `acting_as_member` also works outside the `web` group.
- `session_with_tokens(&tokens)`: exercises the real middleware.
- With `signin`, the fake also serves every custom sign-in call: see [Testing a custom sign-in](#testing-a-custom-sign-in).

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

[`examples/demo`](https://github.com/LunaLabsCo/laravel-rust-workos/tree/main/examples/demo) is a complete app: AuthKit login, its own sign-in page (password, verify the email, TOTP, from one handler), a policy, logout. Its tests run each flow against `FakeWorkos`.

## Features

| Feature | Enables | Default |
| --- | --- | --- |
| `session-laravel` | Tokens in the Laravel session; `with_workos::<Store>()` | yes |
| `store-workos` | `WorkosApiStore` | yes |
| `store-memory` | `MemoryStore` | no |
| `store-db` | `DbStore` + its migration; needs a driver | no |
| `sqlite` / `postgres` / `mysql` | The matching Laravel Rust database driver | no |
| `testing` | The test kit (enables `store-memory`) | no |
| `signin` | [Your own sign-in screens](#your-own-sign-in-screens-signin) over WorkOS User Management: password sign-in, sign-up, magic codes, email verification, TOTP, organization selection, Radar, password reset, WorkOS invitations, OAuth and SSO buttons, with `signin::props` and the library calls (enables `session-laravel`) | no |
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
- **Your own sign-in screens (`signin`) have no PHP counterpart:** the PHP package only does hosted AuthKit. They follow Laravel's starter kits instead (Fortify's routes, fields and JSON answers; Breeze's throttle and messages), with two deviations: there is no `remember` checkbox, and "forgot password" answers "sent" for an unknown email too (Laravel Rust's broker does; Breeze reveals it). `InvitationAccepted` is new.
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
