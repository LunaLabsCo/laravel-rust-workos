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
