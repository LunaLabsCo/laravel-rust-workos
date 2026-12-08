# Design decisions (user answers)

These override the "recommended" assumptions marked ⟲ in PLAN.md.

## Sealed-session login (Q13–Q17), answered 2026-12-07
- Q13 How session-sealed authenticates: **RequestGuard + our SealedSession middleware** (recommended).
- Q14 What `Authenticated<U>` holds: **token claims plus name/email/avatar profile from the cookie** (recommended).
- Q15 Refresh and logout: **like the PHP package** — refresh when the access token has expired; on ANY refresh
  or validation failure, clear the session/cookie and log the user out. (Differs from the recommendation, which
  kept the cookie and returned 503 on WorkOS/JWKS outages.)
- Q16 Sealing key: **WorkOS cookie password plus a list of previous passwords for rotation**; cookie excluded
  from the framework's EncryptCookies (recommended).
- Q17 Logout: **clear the cookie and redirect to WorkOS's logout URL** (recommended).

## Standing rule (user, 2026-12-07)
Follow what the PHP package `laravel/workos` does, unless it conflicts with Rust or Laravel Rust.
Where the PHP package has no equivalent behaviour, use the plan's recommendation.

## Org roles and permissions (Q3–Q7)
- Q3 How claims reach policies: **`Member<U>` wrapper** (recommended; PHP has no roles support, so no PHP precedent).
- Q4 Source of roles/permissions: **access token only** (matches PHP, which only reads the token).
- Q5 Org switching: **no switching in v1** (PHP has none). Drop the refresh-with-organization_id switch from v0.1.
- Q6 No org / bad claims: **each policy decides; org is optional** (PHP's organizationId is nullable and nothing
  enforces it). No `RequireOrganization` middleware in v0.1. Claims that fail to verify log the user out (Q15, PHP).
- Q7 v1 scope: **string checks only** (no `fga`, no typed permissions in v1).

## Webhook user sync (Q8–Q12) — PHP has no webhook code, so the recommendations stand
- Q8 Webhook + Events API poller, both feeding one `Sync::apply`.
- Q9 Inline store sync (5xx on store error so WorkOS retries), app events via `dispatch_background`.
- Q10 Cache dedupe by event id + `updated_at` guard, tombstone after delete.
- Q11 Typed events + generic fallback.
- Q12 `webhooks` Cargo feature, works on every store. `user.deleted` removes the local row only when
  `sync.delete = true`; `user.created` does not create rows for users who never logged in.

## Plan (Q18–Q20)
- Q18 Crate name: **`laravel-rust-workos`** (the repo name), lib `laravel_workos`, with an "unaffiliated
  community package" notice in the description and README.
- Q19 Dependencies: accept aws-lc-rs; exact pins `laravel-rust = "=0.2.0"`, `workos = "=3.7.0"`; ask WorkOS
  upstream for a ring backend.
- Q20 Next: **scaffold M0 + v0.1 now**.

## U0 spike follow-up (2026-12-07)
- Member test presets on `Authenticate` routes: **both** — the session middleware copies a preset member to the
  session guard's `User` (web routes), and ship `testing::acting_as_member(&m)` that presets both types.
  Rationale: in PHP, `actingAs($user)` just works on `auth` routes; plain `acting_as` should too.
- Drop the `CurrentMember<U>` extension: `RequestUser::insert` alone is enough (spike point 1).
- Middleware logout uses the http::Request round-trip workaround from the spike (spike point 3).

## U1 follow-up (2026-12-07)
- Failed verify/refresh response (Q15): **log out and redirect to `/`**, like PHP's `ValidateSessionWithWorkOS`.
  (U7 may return 401 instead for requests that expect JSON, matching Laravel's own convention.)
- License: **MIT**, like `laravel/workos` and laravel-rust.
- Commit `Cargo.lock`.
- Open: a guest reaching `authorize::<Member<U>>` on a public route gets a 500; U7's middleware should turn this into
  401/403 (tracked from U8a's `authorizing_a_guest_against_member_is_a_server_error` test).
- Refresh trigger (PHP parity, standing rule): like PHP's `ensureAccessTokenIsValid`, U7 tries a refresh on ANY
  verify failure (expired or `invalid_jwt`), and logs out only when the refresh fails. Hard rejections that a
  refresh can't fix (impersonator mismatch, agent/widget token) still log out directly.
- Refresh survives disconnects (U7b): the single-flight WorkOS refresh runs as a detached task in the caller's
  application context (`Context::current()` + `tokio::spawn`, like `laravel::task::spawn`) and publishes its outcome
  on a `watch` channel, so a dropped initiating request no longer makes the next caller resend a rotated refresh
  token. Still keyed by SHA-256 of the refresh token, 30 s reuse window. `Refreshed::reused` is `false` for the
  first caller to see the outcome (not necessarily the starter), so `SessionRefreshed` still fires once.
- Store migrations (U5): add `fn migrations() -> Option<Migrations> { None }` to `UserStore`; `DbStore` overrides it
  and the provider registers it only for the app's chosen store. Feature unification must not migrate apps that
  don't use `DbStore`.
- `DbStore::sync` follows PHP: new users get name/email/workos_id/avatar/email_verified_at; later logins update
  only `avatar`. Switch `db.rs`'s `full_name` to U4's `Profile::name`.

## W5 store-model + ludus live test (2026-12-08)
- **Existing apps keep their own guard.** Laravel Rust 0.2 allows one session guard; a starter-kit app's guard logs
  in its `User`. PHP signs the app's `User` in through the app's guard, so `ModelStore<User>` does the same: the app
  adds only `WorkosServiceProvider::<ModelStore<User>>`; our callback, middleware and logout work through whatever
  guard logs in `S::User` (the guard's provider doesn't matter). `with_workos::<ModelStore<M>>()` stays for new apps.
- **`WorkosModel` shape:** the crate does the lookups (by `workos_id` via `WORKOS_ID_COLUMN`, and by key) with the
  framework's hidden `laravel::model::__query` (exact pin; FW-13). Creating and updating are app hooks
  (`create_from_profile`, `update_from_profile(&mut self)`) written with the app's `create!`/`update!`, instead of the
  plan's sync `from_profile(&Profile) -> Self` + `fill`: a starter `User` has relation slots, timestamps and a
  required `password`, so an unsaved struct can't be built generically, and `create!` checks required columns at
  compile time. PHP's defaults (create: name/email/email_verified_at/workos_id/avatar; update: avatar only) live in
  the README example.
- **Linking (addition to PHP):** `find_existing(profile) -> Option<M>` (default `None`, like PHP, which only links
  through a custom `findUsing`) plus `link(&mut self, profile)`, which must write `workos_id`, so a linked user is
  found by WorkOS ID next time (re-matching by email on every login would be a takeover path if emails change). A
  user already linked to a *different* WorkOS user is refused. A linked user is `Synced::Existing`: no
  `UserRegistered`. The docs require matching only on `profile.email_verified`.
- **Boot check:** the provider fails at boot when the framework's auth registry has no guard for `S::User`
  (`laravel_http::auth::Registry::definition`, FW-12), rather than at `/workos/login`.
- **Second-guard panic:** `with_workos`/`auth` read `AuthConfig`'s `Debug` output to detect an existing guard and
  panic with the existing-app setup; `with_workos` captures `Location::caller()` so the message names the app's line.
- **Login page (ludus finding 1):** the provider-only setup never marks a login page. `mark_login_page` skips ours
  when the app already marked one (`#[auth::page(login)]` is discovered before any `with_auth`), so the app's page
  wins; read from `AuthConfig`'s `Debug` output (FW-12).
- **No credentials needed off the WorkOS paths (ludus finding 2):** `WorkosApiStore` resolves `Workos` at its first API
  call (`Authenticate` builds the guard's provider, and so the store, even for guests).
- **Builders' roles (ludus finding 5):** WorkOS documents only the singular `role` claim (the selected membership's
  role, only with an organization); `roles` is undocumented. The builders keep the two consistent: `role(r)` also
  lists `r` in `roles`, `roles([..])` sets an empty `role` to the first. `Member::has_role` already checks both.
- **`SESSION_DRIVER=database` (ludus finding 7):** string user IDs (`WorkosApiStore`, `MemoryStore`) don't fit the
  framework's `BIGINT` `sessions.user_id` on PostgreSQL/MySQL. Fix by documentation and a migration (the framework's
  documented way for UUID keys), plus `tests/database_sessions.rs` (fails on the real-database rows with the
  framework's table). No boot-time schema check: booting would have to query the database before migrations run.
  `DbStore` (`i64`) and `ModelStore` (the app's key) are unaffected, as is PHP (integer local users).
- **`jsonwebtoken` stays `=10.3.0`:** `workos =3.7.0` pins `jsonwebtoken = "=10.3.0"` exactly, and Cargo can't hold
  two semver-compatible 10.x copies, so 10.4.0 needs a workos release.

## Where the callback lands (2026-12-08)
- **Deviation from PHP's `URL::previous()`.** Ludus users landed on
  `/.well-known/appspecific/com.chrome.devtools.json` after login: Chrome DevTools requests it in the background, the
  app's `fallback(|| abort(404))` matches it, and the framework's session middleware records any `GET` to a matched
  route (fallback included) as the previous URL. Laravel PHP's `StartSession` does the same, so PHP laravel/workos has
  the same bug. Following PHP gives a broken result here, so we don't.
- **The intended URL wins.** `/workos/login` reads Laravel's `url.intended` (set when `Authenticate` sends a guest to
  log in) with `get`, not `pull`, so a reload of the login page or Back from AuthKit keeps it; the callback `forget`s
  it after a sign-in, like `Redirect::intended`. Like Laravel, an intended URL left by an abandoned login still wins
  over the previous URL at a later, voluntary login; accepted. The key is a crate-private constant upstream, so we
  name it (FW-16).
- **Then the previous URL, filtered** (`landing_page`, `src/routes/login.rs`): same origin, not the root, not our
  routes (exactly `{prefix}/login`, `/callback` and `/logout`: an app's own pages under our prefix, such as ludus's
  `/workos/admin`, are real landing pages), not `/login`, not under `/.well-known/`, and not a last path segment with an asset or data extension
  (`NOT_A_PAGE`: `json`, `js`, `css`, `map`, `ico`, images, fonts, `txt`, `xml`, `webmanifest`). A dot elsewhere in the
  path (`/users/jane.doe`) is fine. The intended URL goes through the same filter.
- **`/login` is a convention, not a lookup**: the framework's marked login page (`Pages::login`) is `pub(crate)`, so
  the crate can't find an app's own login page's path (FW-16). Our own login route is skipped as one of our routes.

- **A logged-in user without a WorkOS session gets `403` from the `Member<U>` extractor**, JSON or not; a guest still
  gets `unauthenticated()` (login redirect, or `401`). Laravel's convention: `401` means not authenticated, and a
  password user is; a `401` would also send a logged-in browser to the login page. PHP has no equivalent (its
  `ValidateSessionWithWorkOS` logs a token-less session out and redirects to `/`, which our whole-`web`-group middleware
  can't do). The extractor checks a `RequestUser<U>` preset, then the session guard's user, and calls `Auth::<U>::of`
  only when the request has a session and a guard logs in `U`, so it never logs the framework's error.
- **The framework's `ERROR` log stays for `Authenticated<Member<U>>`, `Auth<Member<U>>` and
  `request.authorize::<Member<U>, ..>`**: `Auth::<Member<U>>::of` fails before any crate code runs, and there is no guest
  preset. The README and the demo use the `Member<U>` extractor and `member.authorize(..)`; FW-14 tracks the upstream fix.
- **An email clash on create is `Error::UserConflict` (`403`)**, for any `ModelStore` user whom `find_existing` doesn't
  return (unverified email, or no linking), not only unverified ones. PHP's default `createUsing` doesn't check, so the
  database error reaches the app there. The "already linked to another WorkOS user" refusal stays a `500` (the app's
  `find_existing` returned a user it shouldn't have).
- **`WorkosModel::update_from_profile` defaults to a no-op**; PHP's default updates the avatar, and the README example
  overrides it to match.
- **Testing:** `Profile::unverified()` (only with `testing`).
- **Builders' roles:** fixed by dadb990 and on `main`; ludus's path dependency includes it. A test through the real
  middleware (`a_tokens_role_reaches_roles`) now covers `TokenBuilder` and `MemberBuilder`.

## Custom sign-in screens (proposed, 2026-12-08)
- Design only: [`docs/design/custom-signin.md`](design/custom-signin.md). Nothing is built. Its §11 lists the decisions it
  makes without asking, and its §14 asks Q21–Q24 (WorkOS-outage policy, who sends ludus's emails, ludus invites vs WorkOS
  invitations, minors' accounts at WorkOS). Answers go here when they arrive.
- **Answers (user, 2026-12-08)**, as the coordinator's Q31–Q34 (the design's Q21–Q24):
  - **Outage (Q21 → B):** add an opt-in `WORKOS_REFRESH_OUTAGE=keep`: on a WorkOS 5xx or timeout during refresh, keep
    the session and answer 503; a revoked session still logs out. The default stays PHP's (log out); ludus turns it on.
  - **Emails (Q22 → A):** WorkOS sends the reset, verification and magic-code emails (pt-BR, custom email domain).
    `WORKOS_EMAILS=app` is not needed for ludus; build it only if cheap.
  - **Invites (Q23 → A):** ludus keeps its own invites; accepting one creates the WorkOS user already verified through
    the library API.
  - **Minors (Q24 → A):** accepted; covered by ludus's privacy terms and guardian consent. No local-password carve-out.
- If accepted, W6's password reset folds into the design's unit C5 (one reset design, not two).
