# Changelog

All notable changes to this crate are documented here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the crate follows [Semantic Versioning](https://semver.org/) (0.x: a minor release may break the API).

## [Unreleased]

### Added

- **`WORKOS_REFRESH_OUTAGE=keep`:** when a refresh fails because WorkOS is down (`5xx`, `429`, timeout, connection failure), keep the session and answer `503` instead of logging out. A revoked refresh token still logs out. The default (`logout`) stays PHP's. The single-flight refresher no longer reuses a finished outage for 30 seconds, so the next request retries. `testing::Outcome::Timeout` fakes a refresh timeout.
- **`signin`: your own sign-in screens over WorkOS User Management** (README "Your own sign-in screens", design in `docs/design/custom-signin.md`). The app renders every page; the crate owns the `POST` routes, the step logic and the error mapping, following Fortify's paths, fields and JSON answers and Breeze's throttle and messages. Every route answers a plain form (redirect, flashed errors), an Inertia visit and JSON (`200 {"next", …}`, `422 {message, errors}`), and every sign-in ends like the AuthKit callback (store sync, `UserRegistered`, session login, `SignedIn`).
  - **Routes** (under `WORKOS_SIGNIN_PREFIX`, default `WORKOS_PREFIX`): `POST /login` (password; five failed attempts a minute per email and IP; the same `auth.failed` for an unknown email), `POST /register` (off unless `WORKOS_SIGNIN_REGISTER=true`; WorkOS's strength rules as `password` errors; a taken email as `validation.unique`), `POST /magic-code` and `/magic-code/verify` (off unless `WORKOS_SIGNIN_MAGIC_CODE=true`; "sent" for an unknown email too, which WorkOS signs up while the dashboard allows it), `POST /email/verify` and `/email/verification-notification`, `POST /two-factor-challenge` (TOTP challenge and enrolment), `POST /organization`, `POST /radar-challenge`, `POST /forgot-password` (always "sent") and `/reset-password` (a reset ends the user's WorkOS sessions), and `DELETE /pending` ("use another account"). W6's unrouted reset stub is gone.
  - **Steps:** a sign-in WorkOS pauses (`email_verification_required`, `mfa_challenge`, `mfa_enrollment`, `organization_selection_required`, `radar_email_challenge`) becomes a pending sign-in in the session (15 minutes; a new verification code restarts them; the 3rd wrong code ends it, before WorkOS's own lock on the 4th) and a redirect to the step's page (`WORKOS_SIGNIN_*_PAGE`, else the login page). `signin::PendingSignIn` reads it, and `signin::props` gives the page its props contract (step, email, factors, organizations, the TOTP QR code, the methods that are on).
  - **Library calls** for the app's own handlers, each returning `Result<Outcome, SignInError>`: `signin::password`, `register` (`.email_verified()` for an address the app proved), `send_magic_code`, `magic_code`, `verify_email`, `two_factor`, `select_organization` and `radar_challenge`, with `.return_to(..)` so a later step lands back on the app's page; plus `send_reset_link`, `reset_password` and `invitation`.
  - **OAuth and SSO buttons:** `GET {prefix}/login` takes `?provider=` from `WORKOS_SIGNIN_PROVIDERS` and `?connection_id=` / direct `?organization_id=` with `WORKOS_SIGNIN_SSO` (anything else is a `404`). The callback turns WorkOS's continuations into the pending step instead of a `400`. `sso_required` restarts the login through the named connection; `organization_authentication_methods_required` goes to the login page with the allowed methods.
  - **WorkOS invitations** (`WORKOS_SIGNIN_INVITATIONS=true`): an `invitation_token` on sign-up, password sign-in, magic codes or `GET {prefix}/login` is checked before use; sign-up sets the password of the user WorkOS created for the invitation, never of a verified account. `signin::InvitationAccepted` follows `SignedIn` for the invited email, also after a step and on the AuthKit path (the login carries the invitation to the callback).
  - **Radar:** `signals_id` passes through, `radar_auth_attempt_id` goes from `create_user` and `create_magic_auth` to the grant, the email challenge is step `radar`, and a block (`policy_denied`) is a generic refusal.
  - **Emails:** WorkOS sends them by default, in `WORKOS_LOCALE`; with `WORKOS_EMAILS=app`, `signin::MagicCodeCreated` and `PasswordResetLinkCreated` feed the app's mailer.
  - **`laravel_workos::Refused`:** a store refuses a user (a field error on the sign-in routes, `403` on the callback), and the WorkOS session is revoked, as it now is for `Error::UserConflict`.
  - **Settings** `WORKOS_SIGNIN_*`, `WORKOS_EMAILS` and `WORKOS_LOCALE`, checked at boot, and the messages in `WorkosConfig.signin.messages`.
  - **Testing:** `FakeWorkos` serves every grant and call (`user_with_password`, `next_password_grant`, `next_code_exchange`, `next_email_verification`, `next_organization_selection` with `testing::Continue`, `organizations`, `next_code`, `last_verification_code`, `last_magic_code`, `last_radar_code`, `last_password_reset`, `invite`, `invite_to`, `reply_once`, …), plus `testing::sign_in_with_password` and `testing::PendingBuilder`.
  - **Measured against WorkOS staging** (`docs/research/live-signin.md`, the ignored `tests/live_signin.rs`): password sign-in, email verification, magic codes, sign-up, invitations, reset, TOTP and organization selection, and `FakeWorkos` answers as staging did (statuses, messages, per-code locks, TOTP challenges that expire after 10 minutes with `expire_totp_challenges`). A magic code for an unknown email creates the WorkOS user when it's sent, while the dashboard allows sign-up, and a magic code verifies the email, so no `verify-email` step follows it. A TOTP code posted after its challenge expired gets one new challenge; `reset_password` reports the email verified, though WorkOS answers with the user as it was before; WorkOS's password-rule messages are trimmed.
  - **`examples/demo`** has its own sign-in page, every step from one handler in plain HTML, next to hosted AuthKit; its test runs password → verify email → TOTP against the fake.
- **`WORKOS_LOGOUT=revoke`:** logout revokes the WorkOS session with an API call and redirects straight to `WORKOS_LOGOUT_REDIRECT` (or `/`), so the browser never visits WorkOS. A failed revoke is logged; the local logout happens either way. The default (`redirect`) stays PHP's. `FakeWorkos::next_revoke` fakes a failure.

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
- **The sign-in routes' validation messages are translatable.** Laravel Rust 0.2 has no lang files and its validation messages are English literals (FW-17), so `WorkosConfig.signin.messages` now words them too: `required`, `email`, `confirmed` (`:attribute`), and `attributes` for the field names (`"password" => "senha"`). The defaults are the framework's English, unchanged.
- **WorkOS's password rules have stable codes.** `SignInError::WeakPassword` now holds `Vec<signin::FailedPasswordRule { code, message, minimum_length }>` instead of the messages alone (`code` is WorkOS's, such as `password_too_short` or `password_too_weak`), and `WorkosConfig.signin.messages.password_rules` maps a code to a template (`:min`), so the `password` errors on `POST /register` and `/reset-password` can be translated. A rule without a template keeps WorkOS's message.
- **`signin::create_password_reset(email)`**: a reset link without a `Request`, for a console command or a job (PHP's `createPasswordReset`). WorkOS emails it, or `WORKOS_EMAILS=app` dispatches `PasswordResetLinkCreated` with the absolute link as before. It returns `Ok(Some(signin::PasswordReset { email, workos_id, token, url }))` (its `Debug` hides the token and link), or `Ok(None)` when WorkOS has no user with the email. It isn't throttled; `send_reset_link(&request, ..)` and `POST {prefix}/forgot-password` still are, and are built on it.
- **`laravel_workos::ApiErrorKind`** classifies a WorkOS SDK error from the app's own user calls, such as `create_user` in an import or a console command: `ApiErrorKind::of(&error)` is `EmailTaken` (`email_not_available` inside `user_creation_error`, or `email_already_in_use`), `InvalidEmail`, `WeakPassword` or `Other` (`#[non_exhaustive]`). Apps no longer parse `raw_body`. `SignInError::EmailTaken` uses the same list.
- **`FakeWorkos` keeps the passwords that later grants check.** A user created with `password_hash` and `password_hash_type` (a migration's import) signs in with the original password when the type is `bcrypt` (Laravel's `$2y$` included); other types are recorded but never match. `FakeWorkos::password_hash_of(id)` returns the import as a `testing::ImportedPasswordHash { hash, hash_type }`, and `password_of` stays the plaintext one. A confirmed password reset now sets the new password, so the password grant takes it and refuses the old one (or the imported hash).
- **`FakeWorkos::assert_not_called(method, path)`**, the opposite of `assert_called`: it panics with the count and the bodies of the requests that hit the path.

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
