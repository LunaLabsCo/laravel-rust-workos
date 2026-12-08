# Changelog

All notable changes to this crate are documented here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the crate follows [Semantic Versioning](https://semver.org/) (0.x: a minor release may break the API).

## [Unreleased]

### Added

- **`WORKOS_REFRESH_OUTAGE=keep`:** when a refresh fails because WorkOS is down (`5xx`, `429`, timeout, connection failure), keep the session and answer `503` instead of logging out. A revoked refresh token still logs out. The default (`logout`) stays PHP's. The single-flight refresher no longer reuses a finished outage for 30 seconds, so the next request retries. `testing::Outcome::Timeout` fakes a refresh timeout.
- **`signin` feature (0.2 work in progress, unit C1):** the core of custom sign-in screens. `signin::PendingSignIn` (extractor for the pending step, 15-minute expiry), `signin::props` (the page's props contract), `signin::SignInError` (WorkOS sign-in errors as field errors), the `WORKOS_SIGNIN_*`, `WORKOS_EMAILS` and `WORKOS_LOCALE` settings (checked at boot), and `testing::PendingBuilder`. No routes yet.
- **Custom sign-in, unit C3 (`signin`): the email-verification step and magic codes.** `POST {prefix}/email/verify` and `/email/verification-notification` (resend: looks the user up from the verification record, 1 a minute per user, restarts the pending sign-in's 15 minutes), `POST {prefix}/magic-code` and `/magic-code/verify` (behind `WORKOS_SIGNIN_MAGIC_CODE=true`; an unknown email answers "sent" like a known one). Each answers forms, Inertia and JSON; the 3rd wrong code ends the sign-in, as WorkOS's own lock does. `signin::MagicCodeCreated` for `WORKOS_EMAILS=app`. `FakeWorkos` serves magic auth, email verification and its resend (`next_code`, `last_magic_code`, `last_verification_code`, `pending_verification`, `reply_once`); `PendingBuilder::email_verification`.
- **Password reset (`signin`, unit C5):** `POST {prefix}/forgot-password` (always "sent", 1 link a minute per email and 6 per IP) and `POST {prefix}/reset-password` (WorkOS's strength messages; a bad or used token is `passwords.token`), Fortify's paths and fields, plus the library calls `signin::send_reset_link` and `signin::reset_password`. `WORKOS_EMAILS=app` dispatches `signin::PasswordResetLinkCreated`. A reset ends the user's WorkOS sessions, so their browsers are logged out at the next refresh. The fake serves both calls (`FakeWorkos::last_password_reset`). W6's unrouted reset stub is gone.
- **`signin`, unit C7 (organizations, SSO, OAuth buttons):** `GET {prefix}/login` takes the app's own buttons through an allow-list (`?provider=` from `WORKOS_SIGNIN_PROVIDERS`, `?connection_id=` and direct organization SSO only with `WORKOS_SIGNIN_SSO`; anything else is a `404`). The callback turns WorkOS's continuations into the pending step instead of a `400`, follows `sso_required` to the named connection, and sends `organization_authentication_methods_required` to the login page with the allowed methods. `POST {prefix}/organization` (`routes::select_organization`) finishes organization selection. `FakeWorkos::organizations`, `next_code_exchange`, `next_organization_selection` and `testing::Continue` fake them.
- **`signin`, unit C6 (TOTP):** `POST {prefix}/two-factor-challenge` (`code`, Fortify's path) and `signin::two_factor(request, code)` finish a sign-in that WorkOS paused with `mfa_challenge` (step `two-factor`) or `mfa_enrollment` (step `two-factor-enrol`). The enrolment (factor, QR code, secret, with `APP_NAME` as the issuer) is created by the step's first `signin::props`, and the challenge by the first code, each once per pending sign-in, so reloads create nothing new. The 3rd wrong code ends the sign-in; five codes a minute per email (Fortify's `two-factor` limiter). A page test on `two-factor-enrol` sets `PendingBuilder::totp(..)` (or a `.user(..)` the fake knows), since the props enrol otherwise. `signin::TotpEnrolment`'s `Debug` no longer shows the secret. The fake serves enrolment, challenges and the TOTP grant (`testing::Continue::TwoFactorEnrol`, `FakeWorkos::totp_factors`; the right code is `123456`).
- **`WORKOS_LOGOUT=revoke`:** logout revokes the WorkOS session with an API call and redirects straight to `WORKOS_LOGOUT_REDIRECT` (or `/`), so the browser never visits WorkOS. A failed revoke is logged; the local logout happens either way. The default (`redirect`) stays PHP's. `FakeWorkos::next_revoke` fakes a failure.
- **`signin`: password sign-in (unit C2).** `POST {prefix}/login` (`email`, `password`) over WorkOS's password grant, with Breeze's throttle (five failed attempts a minute per email and IP, then `auth.throttle`), the same `auth.failed` message for a wrong password and an unknown email, `Redirect::intended` (else `WORKOS_HOME`), a redirect to the step's page (or `200 {"next": …}` for JSON) when WorkOS wants another step (verify the email, pick an organization, …), and C7's answers to `sso_required` and auth methods. `DELETE {prefix}/pending` forgets a pending sign-in ("use another account"). `signin::password(request, email, password).return_to(..)` does the same from an app's own handler and returns an `Outcome` (signed in, or the next step); `signin::verify_email`, `signin::send_magic_code`, `signin::magic_code` and `signin::select_organization` do the same for C3's and C7's steps, whose routes are now built on them. Testing: `testing::sign_in_with_password`, `FakeWorkos::user_with_password` and `next_password_grant`, and the fake's password grant (an unverified user gets the email-verification step; `FakeWorkos::organizations` applies as for a code exchange).
- **`signin`: sign-up and WorkOS invitations (unit C4).** `POST {prefix}/register` (`routes::sign_up`; Fortify's fields; off unless `WORKOS_SIGNIN_REGISTER=true`, or `WORKOS_SIGNIN_INVITATIONS=true` for invitation sign-up only; 5 a minute per IP; WorkOS's strength rules as `password` errors, a taken email as `validation.unique`; JSON `201` once signed in) and `signin::register(request, email, password)` (`.first_name`, `.last_name`, `.invitation_token`, `.return_to`, and `.email_verified()` for an app that proved the address itself). An invitation token is checked (pending, same email) before anything uses it, on sign-up, `POST {prefix}/login` (`signin::password(..).invitation_token(..)`), magic codes and `GET {prefix}/login` (appended to the authorization URL); sign-up sets the password of the user WorkOS created for the invitation, never of a verified account. `signin::InvitationAccepted` follows `SignedIn`, also after a step; `signin::invitation(token)` reads an invitation for the app's page. `laravel_workos::Refused`: a store refuses a user (a field error on the sign-in routes, `403` on the callback), and the WorkOS session is revoked, as it now is for `Error::UserConflict`. `FakeWorkos::invite`, `invite_to`, `stale_invitations`, `invitation_accepted`, `password_of`, and the fake's user create, list and update.
- **`signin`: Radar (unit C8).** `signals_id` passes through on `POST {prefix}/login`, `/register` and `/magic-code` (`.signals_id(..)` on `signin::password`, `signin::register` and `signin::send_magic_code`), and Radar's `radar_auth_attempt_id` goes from `create_user` and `create_magic_auth` to the grant. A `radar_email_challenge` is step `radar`, finished by `POST {prefix}/radar-challenge` (`code`) or `signin::radar_challenge(request, code)` (the 3rd wrong code ends the sign-in; five codes a minute per email). A Radar block (`policy_denied`) is the generic "We couldn't sign you in. Please contact support." on the login page and now `ends_pending()`; a magic-code send still answers "sent". The fake serves the challenge and its grant (`testing::Continue::Radar`, `Continue::PolicyDenied`, `FakeWorkos::last_radar_code`, `PendingBuilder::radar_challenge`).

- **`ModelStore<M>` (`store-model`): WorkOS login in an app that already has login.** The app keeps its own session guard (`auth.session::<model::Users<User>>()`, as the official starter kit registers it) and adds only `WorkosServiceProvider::<ModelStore<User>>`. WorkOS users sign in as the app's `User`, and password login keeps working.
  - `WorkosModel`: the store finds users by the `workos_id` column (`WORKOS_ID_COLUMN`) and by key. The app writes `create_from_profile` (PHP's `createUsing`) and `update_from_profile` (PHP's `updateUsing`) with its own `create!`/`update!`.
  - Linking: `find_existing` (default `None`, like PHP) can return an existing user, such as one with the same verified email; `link` then writes its `workos_id`. A user already linked to another WorkOS user is refused.
  - A concurrent first sign-in reuses the winner's row, like `DbStore`.
- **`testing::sign_in(&app, workos_id)`:** a real sign-in through our login and callback routes against `FakeWorkos`, handling the OAuth `state`. `.from(&response)` starts from an earlier response, and `.header(..)` adds a header to both requests. Apps no longer need a `url` dev-dependency for it.
- **`FakeWorkos::current()`:** the fake that `TestWorkos::install` put in the app, for test bodies (no `thread_local` needed).
- **`laravel_workos::auth::mark_login_page`** is public, for apps that add only the provider and want our login route as their login page.
- **`WorkosApiStore::lazy(ttl)`.**
- **`Error::UserConflict` (`403`):** `ModelStore` refuses a first-time WorkOS user whose email (or another unique value) a local user already has and `find_existing` didn't link, such as an unverified email. It used to fail with the database's `500`.
- **`Profile::unverified()`** (`testing`): `profile("user_01", "ada@example.com").unverified()`.

### Changed

- **The provider fails at boot when no session guard logs in its store's user type**, with what to change, instead of failing at the callback after WorkOS used up the code.
- **`with_workos` and `laravel_workos::auth` panic with the fix when the app already has a session guard** (keep yours, add only the provider, with `ModelStore<User>`). The panic points at the app's `with_workos` or `auth` line (`#[track_caller]`).
- **An app's own login page wins.** When the app marks its own login page before `with_workos` (as `#[auth::page(login)]` does), we don't mark ours, so a starter app no longer fails to boot over two login pages.
- **`WorkosApiStore` resolves the WorkOS client only when it calls the API.** Guests on `Authenticate` routes, and an app's test suite without `WORKOS_*`, no longer fail with a missing credential. `WorkosApiStore::workos()` now returns `Option<&Workos>`.
- **`TokenBuilder::role` / `MemberBuilder::role` also list the role in `roles`, and `roles(..)` sets an empty `role` to the first one**, so `role()`, `roles()` and `has_role()` agree.
- **A `Member<U>` extractor answers `403` for a logged-in user without a WorkOS session** (a password user, or `acting_as(&user)`), JSON or not, instead of `401`. A guest still gets the login redirect or `401`. It never logs an error: it checks for a member before asking the framework.
- **`WorkosModel::update_from_profile` has a default that does nothing.** PHP's updates the avatar; the README example still does.
- The README's policy example and `examples/demo` use the `Member<U>` extractor and `member.authorize(..)` instead of `request.authorize::<Member<U>, ..>`, which makes the framework log an error for guests and password users before our middleware turns it into a `403` (FW-14).
- `store-model` is no longer marked as not implemented. `ModelStore::apply` (webhook sync) still panics, like every store's, until `webhooks` lands.

### Fixed

- **After login the user no longer lands on a request they never saw**, such as `/.well-known/appspecific/com.chrome.devtools.json` (Chrome DevTools fetches it in the background, and an app's fallback route makes the session record it as the previous URL). The callback now returns to the page a guest tried to visit before `Authenticate` sent them to log in (Laravel's `url.intended`, forgotten once used), else to the previous URL, and skips `/.well-known/`, `/login` and paths with an asset or data extension (`.json`, `.js`, `.css`, `.map`, `.ico`, `.png`, `.svg` and the like), landing on `WORKOS_HOME` instead.

- **After login the user lands on the app's page under our route prefix that they tried to visit**, such as `/workos/admin`. The callback treated every path under `WORKOS_PREFIX` as one of our routes and dropped it, so it landed on `WORKOS_HOME`. Only our `login`, `callback` and `logout` paths are skipped now.

- `tests/db_store.rs`'s `another_store_does_not_get_the_users_migration` used sqlite whatever `DB_URL` said, which failed the Postgres and MySQL CI rows.

### Documented

- The framework's `Authenticated<Member<U>>`, `Auth<Member<U>>` and `request.authorize::<Member<U>, ..>` log an `ERROR` for a guest or password user (FW-14 in `docs/UPSTREAM.md`); use the `Member<U>` extractor.

- The two setups (new app vs. app with login), the boot check, password users and `Member<U>`, `WORKOS_MARK_LOGIN_PAGE`'s scope, `acting_as_member`, and that `SESSION_DRIVER=database` with `WorkosApiStore`/`MemoryStore` needs a string `sessions.user_id` on PostgreSQL and MySQL (with the migration).

## [0.1.0] - unreleased

The first release: WorkOS AuthKit login for Laravel Rust 0.2 with sessions in the Laravel session, roles and permissions in policies, three user stores, and a testing kit. Built on `laravel-rust =0.2.0` and `workos =3.7.0`. MSRV 1.99.

### Added

- **One-line setup:** `Application::configure().with_workos::<Store>()` adds the service provider and the session guard. The explicit form is `WorkosServiceProvider::<S>` + `laravel_workos::auth::<S>`.
- **Configuration** from `WORKOS_*` env vars (`WorkosConfig`). Missing credentials are reported at first use, and malformed values fail at boot. `Debug` redacts the secrets.
- **Routes** `GET /workos/login`, `GET /workos/callback`, `POST /workos/logout` in the `web` group (`WORKOS_PREFIX`, `WORKOS_ROUTES`):
  - Login: AuthKit with PKCE and a random state. The `screen_hint`, `domain_hint`, `login_hint` and `organization_id` query parameters pass through. The login route is marked as the app's login page (`WORKOS_MARK_LOGIN_PAGE`).
  - Callback: a single-use constant-time state check (403), the code exchange with Radar fields, the store sync, the session login, and a redirect to a same-origin previous page or `WORKOS_HOME`.
  - Logout: a local logout, then WorkOS's logout URL (an expired but genuine token still ends the WorkOS session).
  - Inertia requests get `409` + `X-Inertia-Location`.
- **Session middleware** (`WorkosSession<S>`, appended to the `web` group): it verifies the access token with the SDK's checks on every request, then refreshes once on any failure a refresh could fix. Refresh is single-flight per refresh token, with a 30-second reuse window, so concurrent requests make one WorkOS call. The middleware then inserts `Member<U>`.
- **`Member<U>`:** the app's user plus the verified claims (`organization()`, `role()`, `roles()`, `permissions()`, `session_id()`, `impersonator()`), with `has_role`, `can_do` and `in_org` for `#[policy]` impls. It works as an extractor (`Member<U>`, `Option<Member<U>>`), with `Auth<Member<U>>`, and with `request.authorize::<Member<U>, ..>`. The abilities `has_permission`, `has_role` and `in_organization` are ready-made.
- **Stores:**
  - `WorkosApiStore` (`store-workos`, default): users from the WorkOS API through the Laravel cache (`WORKOS_USER_CACHE_TTL`).
  - `DbStore` (`store-db`): the PHP package's `users` columns, with a migration that creates the table or adds the missing columns.
  - `MemoryStore` (`store-memory`).
  - `UserStore` for custom stores, and `Users<S>` as the framework `UserProvider`.
- **Events:** `SignedIn`, `SignedOut`, `SessionRefreshed`, `SessionInvalidated`, `UserRegistered`.
- **Testing kit** (`testing`):
  - `FakeWorkos`, an in-process WorkOS with request recording and scripted refresh outcomes.
  - `TestWorkos::install`.
  - `TokenBuilder`, which mints RS256 tokens.
  - `MemberBuilder` for `acting_as(&member)`.
  - `session_with_tokens`.
- **A boot warning** when `SESSION_DRIVER=cookie`.
- **`examples/demo`:** a runnable app with login, a policy over `Member<WorkosUser>`, and logout, tested end to end against `FakeWorkos`.

### Behaviour to know

- **A failed refresh logs the user out, including during a WorkOS outage** (PHP behaviour). The middleware dispatches `SessionInvalidated`, then redirects to `/`, or returns `401` for JSON.
- **A guest authorizing against `Member<U>` on a `web` route gets `403`**, not the framework's `500`.
- **Single-flight refresh is per process.** Use sticky sessions with several servers.
- **"Differences from laravel/workos (PHP)"** in the README lists every deliberate deviation.

### Not implemented yet

- `session-sealed` (v0.3), `store-model` (v0.2) and `webhooks` (v0.2) compile, so their planned API is visible, but their functions panic with `todo!()`. `UserStore::apply` and `StoreChange` exist only with `webhooks`.
- The account routes (password reset, email change, account deletion) and the `workos:cookie-password` and `workos:sync-events` commands are planned.
- There is no organization switching and no `RequireOrganization` (by design for 0.1).

[Unreleased]: https://github.com/LunaLabsCo/laravel-rust-workos/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/LunaLabsCo/laravel-rust-workos/releases/tag/v0.1.0
