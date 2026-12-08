# Design: your own sign-in screens, with WorkOS behind them

Status: **accepted; built (C0–C9, §12 complete).** Date: 2026-12-08. The units: C0 (the spike, `docs/research/spike-signin.md`), C1 (the core: `src/signin/`, the outage option), C2 (password sign-in: `POST /login`, `DELETE /pending`, the library calls and their `Outcome`), C3 (the verify-email step and magic codes: `src/routes/signin/`), C4 (sign-up and invitations: `src/signin/register.rs`, `src/signin/invitation.rs`, `src/routes/signin/register.rs`, `Refused`), C5 (password reset: `src/signin/reset.rs`, `src/routes/signin/reset.rs`), C6 (TOTP: `src/signin/two_factor.rs`, `src/routes/signin/two_factor.rs`), C7 (organizations, SSO, OAuth buttons, `WORKOS_LOGOUT=revoke`), C8 (Radar: `src/signin/radar.rs`, `src/routes/signin/radar.rs`) and C9 (the README section, the dashboard checklist, the demo's sign-in page, `InvitationAccepted` on the AuthKit path). Then a live run of C2–C8 against WorkOS staging ([live-signin](../research/live-signin.md), `tests/live_signin.rs`). Where C0's measurements, a unit's build or the live run changed the design, the text says so with **(C0)** to **(C9)** or **(Live)**. What the live run couldn't reach is in §12's last column.

Today the crate does only hosted AuthKit: `GET /workos/login` redirects to WorkOS, and `GET /workos/callback` comes back with a code. This design adds a second way in. The app renders its own sign-in, sign-up, reset and code screens. The crate turns what those screens post into WorkOS User Management API calls, keeps the multi-step state, and signs the user in through the same `SessionLogin` path the callback uses.

The PHP package `laravel/workos` has no custom-UI mode, so there is no PHP behaviour to follow (standing rule, DECISIONS.md). Where Laravel's own starter kits set a convention (Breeze's `LoginRequest`, Fortify's routes and JSON responses, the `auth.*` and `passwords.*` messages), this design follows it. The few places where it doesn't are marked **(deviation)**.

Sources, all read on 2026-12-08:
- **[WD]** The WorkOS docs, read as raw Markdown. The `/docs/reference/user-management/*` pages now 301 to `/docs/reference/authkit/*`. The key pages:
  - [authentication](https://workos.com/docs/reference/authkit/authentication)
  - [authentication-errors](https://workos.com/docs/reference/authkit/authentication-errors)
  - [user](https://workos.com/docs/reference/authkit/user)
  - [magic-auth](https://workos.com/docs/reference/authkit/magic-auth)
  - [email-verification](https://workos.com/docs/reference/authkit/email-verification)
  - [password-reset](https://workos.com/docs/reference/authkit/password-reset)
  - [invitation](https://workos.com/docs/reference/authkit/invitation)
  - [mfa](https://workos.com/docs/reference/authkit/mfa)
  - [rate-limits](https://workos.com/docs/reference/rate-limits)
  - the guides [custom-emails](https://workos.com/docs/authkit/custom-emails), [email-verification](https://workos.com/docs/authkit/email-verification), [email-password](https://workos.com/docs/authkit/email-password), [radar-integration](https://workos.com/docs/authkit/radar-integration), [organization-policies](https://workos.com/docs/authkit/organization-policies) and [invite-only-signup](https://workos.com/docs/authkit/invite-only-signup)
- **[SDK]** The `workos` 3.7.0 crate, cited as `src/...:line`.
- **[FW]** Laravel Rust 0.2.0's sources and `docs/*.md`.
- **[LUDUS]** `/mnt/repos/beasync/ludus-a390dfef`, branch `ghostex/ludus-workos`.

---

## 0. Summary

1. **The crate ships headless POST endpoints plus a library API. The app owns every page.** The endpoints are password sign-in, sign-up, magic code, email-verification code, TOTP, organization selection, Radar challenge, forgot password and reset password.
   - Each endpoint answers the way the framework already answers a validated form:
     - an Inertia visit gets a redirect, with errors in the `errors` prop;
     - a plain form gets a redirect, with flashed errors and old input;
     - JSON gets a `422 {message, errors}` or a `200 {next, …}`.
   - The app renders its own pages and reads the current step from a `PendingSignIn` extractor. The crate ships the props contract (a `Serialize` struct), not React components.
2. **One pending state per browser session.** A WorkOS "continuation" error (`email_verification_required`, `mfa_challenge`, `mfa_enrollment`, `organization_selection_required`, `radar_email_challenge`) becomes a `PendingSignIn` under the session key `workos_pending`. It carries the `pending_authentication_token`, expires after 15 minutes, and is pulled on success.
3. **Every grant ends in the same tail as today's callback.** `AuthenticateResponse` → `Profile` → `SessionLogin::sign_in` (store sync, `UserRegistered`, guard login and session regenerate) → `TokenSet` in the session → `SignedIn`. That tail is extracted from `routes/callback.rs` into one function. `ModelStore`/`WorkosModel`, refresh and logout are unchanged.
4. **OAuth and SSO buttons stay redirects.** They reuse `GET /workos/login`, which gains an allow-listed `provider` / `connection_id`, and the existing callback. The callback learns to turn a continuation error into the pending flow instead of a `400`.
5. **Hosted and custom UI coexist.** Both can be on: the custom UI is a Cargo feature (`signin`) plus per-flow runtime switches. Sign-up is **off by default**, because `create_user` is an API-key call and the docs don't say the dashboard's "Sign up" toggle blocks it.
6. **The SDK can do all of it, with one hole: continuation errors aren't typed.** `workos::Error::Api` keeps the full body (`ApiError::raw_body`, SDK `src/error.rs:12-31`), but no SDK model carries the token, factors or organizations. The crate parses `raw_body` into its own structs, and does so **before** `From<workos::Error> for crate::Error`, which drops the body today.
7. **Ludus can delete its password, reset and local-account code, but not its invites.** It must keep the invite tables, the signed links, guardianship consent, the minor rules and role-by-record. Those are domain logic, and WorkOS invitations can't express them. Section 10 lists what goes, what stays and what changes, and the three facts that reshape the "remove all auth" idea:
   - a WorkOS outage becomes a sign-in outage (and, under Q15, a logout);
   - the `password` column stays (FW-7);
   - minors' accounts would live at a third party.

---

## 1. Facts this design rests on

### 1.1 WorkOS (custom UI = "headless AuthKit") [WD]

- **Endpoint and grants.**
  - Every grant is `POST /user_management/authenticate`.
  - Every grant except `authorization_code` requires `client_secret`, so all of these calls run on the server.
  - Every grant accepts `ip_address`, `user_agent` and `device_id`. `ip_address` is "Required when Radar is in Decision mode".
- **Continuations.** The errors page says the continuation errors "may be returned for an authentication attempt with **any** authentication method". That includes the OAuth/SSO code exchange.

  | Error | Body (beyond `code`/`message`) | Pending token |
  | --- | --- | --- |
  | `email_verification_required` | `email`, `email_verification_id` | yes |
  | `mfa_enrollment` | `user` | yes |
  | `mfa_challenge` | `authentication_factors: [{id, type: "totp"}]`, `user` | yes |
  | `organization_selection_required` | `organizations: [{id, name}]`, `user` | yes |
  | `radar_email_challenge` (preview) | `radar_challenge_id`, `user` | yes |
  | `radar_sms_challenge` (preview, sign-up only) | `user` | yes |
  | `sso_required` | `error`/`error_description`, `connection_ids` | **no** |
  | `organization_authentication_methods_required` | `error`/`error_description`, `sso_connection_ids`, `auth_methods: {password, magic_auth, google_oauth, …}` | **no** |
  | `email_completion_required` (only in the SDK's OpenAPI models) | `email_completion_token` | n/a |

  Not stated in the docs: the HTTP status of these bodies, the pending token's lifetime, the verification code's lifetime, and the reset token's lifetime. **(C0)** Measured on staging ([spike](../research/spike-signin.md)):
  - `email_verification_required` and `organization_selection_required` are **403**; `sso_required` is **400** with OAuth-style `error`/`error_description` plus `email` and `connection_ids`. The parser keys on `code` or `error`, never on the status, so the others (not measurable without the dashboard) don't matter.
  - `email_verification_required` has **no `user`**: only `email` and `email_verification_id`. `organization_selection_required` has the full `user`.
  - Verification codes and reset tokens last **15 minutes**. A pending token is single use; its lifetime is in the spike report.
  - WorkOS allows **3 wrong codes**; the 4th answer is `one_time_code_too_many_attempts`, after which the right code fails too.
  - An unknown email on the password grant is `400 invalid_credentials`, like a wrong password.

  **(Live)** With MFA required on staging ([live-signin](../research/live-signin.md)):
  - `mfa_enrollment` and `mfa_challenge` are **403** too, both with the full `user`; `mfa_challenge` adds `authentication_factors: [{id, type: "totp"}]`.
  - MFA comes **before** organization selection: the TOTP grant answers `organization_selection_required`.
  - The 3-wrong-codes lock is **per code**, not per pending token. A resend's code, a new magic code, or a new TOTP challenge works on the same pending sign-in after a lock.
- **Sign-up.** There is no sign-up endpoint. The flow is:
  1. `POST /user_management/users` (create user; no `invitation_token` field);
  2. the password grant (with `radar_auth_attempt_id` from step 1).

  Email verification is "always on". An unverified user's first authenticate returns `email_verification_required`, unless the user was created with `email_verified: true`, signs up within 10 minutes of an invitation email, or resets their password.
- **Magic auth.**
  - `POST /user_management/magic_auth` creates a 6-digit code that lasts 10 minutes. The docs say it works for "sign in **or sign up**". **(Live)** 600 s measured. For an unknown email, the call itself creates the WorkOS user (unverified), before the code is entered, while sign-up is allowed. A magic grant verifies an unverified user's email.
  - Then `grant_type=urn:workos:oauth:grant-type:magic-auth:code` with `email` and `code`.
- **Password reset.**
  - `POST /user_management/password_reset` returns `password_reset_token` and `password_reset_url`.
  - `POST /user_management/password_reset/confirm` takes `{token, new_password}`. It verifies the email and **revokes all the user's sessions**. **(Live)** Its `{user}` is the user as it was *before* the reset (`email_verified: false` for an unverified one), though the email is verified by then. A weak password there is `400 password_reset_error`, not `password_strength_error`.
- **TOTP.**
  - Enrol: `POST /user_management/users/{id}/auth_factors` (`type: "totp"`). It returns the factor (`qr_code`, `secret`, `uri`) **and** a challenge.
  - Challenge: `POST /auth/factors/{id}/challenge`.
  - Complete: the `mfa-totp` grant. MFA is TOTP only; SMS is a separate, US-only API.
- **Emails.**
  - WorkOS sends the invitation, magic-code, verification and reset emails by default.
  - Each type can be switched off **per environment** (Dashboard → Emails → Configuration). The app then sends its own, using the `code` or token from the API response, or from `GET /user_management/email_verification/{id}`.
  - The SDK's locale enums include `pt-BR` (`enums/create_password_reset_token_locale.rs:180`, and the same for magic auth, verification and invitations).
- **Dashboard → Applications → Redirects.** Sets the redirect URIs, the sign-out URIs, the **password reset URL** (the app reads `token`) and the **user invitation URL** (the app reads `invitation_token`). Both URLs default to AuthKit's pages.
- **Rate limits, per environment.**

  | Call | Limit |
  | --- | --- |
  | `authenticate` | 10 / 60 s per email or challenge |
  | `magic_auth` | 3 / 60 s per email |
  | verification send | 3 / 60 s per user |
  | password reset | 3 / 60 s per email |

  WorkOS sees **the app server's** IP, not the person's. So the app must throttle per client IP itself, and pass `ip_address` so Radar can do its part.

  **(Live)** Staging didn't enforce the `authenticate` and reset limits in a burst: 40 wrong passwords in 12 s and 20 resets in a minute, for one email, never answered `429`. `magic_auth` did, on the 4th call: `429 too_many_requests` with `Retry-After: 600`. The crate's own throttles are what stops guessing. WorkOS stores the `ip_address` and `user_agent` the crate sends on the session.
- **Radar for the API is a preview** (ask support), and starts in log mode. **(Live)** Not active on staging: `signals_id` is accepted and ignored, and `create_user` returns no `radar_auth_attempt_id`.
  - Blocks return `policy_denied`.
  - A missing IP in Decision mode returns `422 ip_address_required`.

### 1.2 The `workos` 3.7.0 SDK [SDK]

- Every call this design needs exists on `client.user_management()`, `multi_factor_auth()` or `organization_membership()`:

  | Purpose | Method (`src/resources/...`) |
  | --- | --- |
  | Authenticate | `authenticate_with_password` (`user_management.rs:1306`), `_magic_auth` (`:1430`), `_email_verification` (`:1472`), `_totp` (`:1512`), `_organization_selection` (`:1552`), `_code` (`:1349`), `_radar_email_challenge` (`:1628`) |
  | Users | `create_user` (`:2139`), `list_users { email }` (`:2095`), `update_user` (`:2202`) |
  | Magic auth | `create_magic_auth` (`:2645`) |
  | Password reset | `reset_password` (`:2028`) *starts* a reset; `confirm_password_reset` (`:2051`) sets the new password |
  | Email verification | `send_verification_email` (`:2324`), `get_email_verification` (`:2007`) |
  | Invitations | `find_invitation_by_token` (`:2492`), `send_invitation` (`:2472`) |
  | MFA | `create_user_auth_factor` (`multi_factor_auth.rs:292`), `challenge_factor` (`:210`) |
  | Authorization URL | `get_authorization_url` with `provider`, `connection_id`, `organization_id`, `login_hint`, `invitation_token` (`:1711`) |

- **Errors:** there is one `workos::Error`, and `Error::Api(Box<ApiError>)` carries `status`, `code` (read from `code`, else `error`), `message`, `retry_after` and **`raw_body: Bytes`** (`src/error.rs:12-31, 56-81`).
  - No model carries `pending_authentication_token`, `email_verification_id`, `authentication_factors` or `user`.
  - Deserializing into the SDK's `*ErrorBody` models would silently drop the token. The crate defines its own.
  - Error codes come from the OpenAPI-generated `workos::ErrorBodyCode` (`enums/error_body_code.rs`):
    - `invalid_credentials`, `email_password_auth_disabled`, `auth_method_disabled`;
    - `email_already_in_use`, `email_not_available`, `user_creation_error`;
    - `password_strength_error`, `password_reset_error`;
    - `invalid_one_time_code`, `one_time_code_expired`, `one_time_code_previously_used`, `one_time_code_too_many_attempts`;
    - `invalid_pending_authentication_token`, `rate_limit_exceeded`.

    The docs don't list the sign-in codes; these come from the spec.
- **Gaps in the SDK:**
  - There is no `authenticate_with_email_completion` (see §5.9).
  - Authenticate bodies send unset optionals as JSON `null` (`user_management.rs:1322`), so the fake must accept `null` values. **(C0)** WorkOS accepts them on the password, email-verification and organization-selection grants.
  - POSTs aren't retried without an idempotency key, which is fine for one-time codes.

### 1.3 Laravel Rust 0.2.0 [FW]

- **Validation:** `#[laravel::input] #[validate(anyone, form = "…")]` structs.
  - `ValidRequest<T>` gives the input plus `request().ip()`.
  - `invalid!(field => "…")` / `InvalidInput::with(..)` answer exactly like a failed validation: redirect back with `errors` and old input for web and Inertia, or `422 {message, errors}` for JSON (`http/src/validation/invalid_input.rs:192-211`).
  - Password fields are never flashed.
- **Rate limits:** `rate_limit::{check, hit, clear, attempt}` with `Limit::per_minute(n)`, plus the `Throttle` middleware. There are no named limiters.
  - The official login recipe is Breeze's `login:{email}|{ip}`, 5 per minute.
  - `??` on `TooManyAttempts` gives a 429 page, not Breeze's field error, so the crate maps it to `invalid!(email => …)` itself.
- **CSRF:** `PreventRequestForgery` covers the `web` group. It accepts `Sec-Fetch-Site: same-origin`, `_token`, `X-CSRF-TOKEN` or `X-XSRF-TOKEN`. Inertia and axios send the `XSRF-TOKEN` cookie automatically.
- **Session:** `put`, `get`, `pull`, `forget`, `regenerate()`, `invalidate()`. There is **no per-value expiry**.
- **Auth:**
  - There are **no auth events** and **no route names**. Routes are addressed by handler (`url::route(handler, ())`).
  - Page marks: `#[auth::page(login | home | reset_password | verification_notice | verify_email)]`.
  - Packages can't register guards.
  - `Redirect::intended` exists.
- **Inertia:**
  - `inertia::render`, `inertia::location(url)` (409 + `X-Inertia-Location` for external URLs), and `Redirect::back()`.
  - A 302 after a POST stays a 302, which Inertia follows.
- **No TOTP and no Fortify-like routes** in the framework. The app writes every handler.

---

## 2. Shape: headless endpoints, a library API, and a props contract

**Decision: Fortify's split.** The crate owns the POST actions and the step logic. The app owns every GET page, the copy and the styling. Three reasons:
- It's the Laravel convention for a backend-only auth package (Fortify ships no views and asks the app for `loginView`, `twoFactorChallengeView`, …).
- It's the only shape that fits an app with domain sign-up steps, such as ludus's invite pages (§10).
- The framework already answers forms three ways (Inertia, plain web, JSON) from the same handler, so headless costs nothing extra.

The crate ships three layers:

1. **Routes** (§3): thin handlers in the `web` group.
2. **A library API** (`laravel_workos::signin`). The routes are built from it, and an app calls it from its own handlers:

   ```rust
   use laravel_workos::signin::{self, Outcome};

   // In the app's own invite-accept handler (its own validation, its own signed URL):
   let outcome = signin::register(&request, signin::NewUser {
       email: invite.email.clone(),
       password: input.password,          // laravel::hash::Password
       first_name: Some(input.first_name),
       last_name: Some(input.last_name),
       email_verified: true,              // the signed invite link proved the address
   })
   .return_to(invite_page_url)            // where any pending step lands when it completes
   .await?;
   match outcome {
       Outcome::SignedIn(_) => Ok(Redirect::to(invite_page_url)), // the page now claims the invite
       Outcome::Pending(next) => Ok(next.into_response(&request)), // e.g. MFA required by the dashboard
   }
   ```

   **`return_to` matters.** A pending step (MFA, Radar) finishes on the crate's route, outside the app's handler. Without `return_to`, it would land on `Redirect::intended`, and the app's own work (claiming an invite, saving form data) would never happen. The pattern is therefore:
   - account creation first;
   - then the app's page, which sees a signed-in user and does its domain step.

   The app's form data is never carried through a pending step. `return_to` must be same-origin (the callback's `same_origin` check).

   **(C4)** As built, `register` has C2's shape, not a `NewUser` struct (a `#[non_exhaustive]` struct can't be built with a literal outside the crate): `signin::register(request, &email, &password).first_name(..).last_name(..).email_verified().invitation_token(..).return_to(..).await`, returning the same `Outcome`. `email_verified()` is the app vouching for the address; the route never calls it.

   **(C2)** As built for `signin::password`:
   - **The call takes the `Request` by value**, not `&request`: the login needs the request's `Parts` (`Auth::of`), and `Request::parts()` is crate-private (FW-2). So `signin::password(request, &email, &password).return_to(url).await`.
   - **`Outcome` is `SignedIn(Done)` or `Pending(Next)`**, `#[non_exhaustive]`, so a match ends with `other => other.into_response()`. Each answers with `into_response()`, no request needed: the call records whether the request expects JSON, and builds a pending step's JSON props, before it gives the request up. `Done::redirect()` is where it goes; `Next::step()`, `pending()` and `page()` describe the step.
   - **One set of tails.** `signin::outcome::{finish, pend, next}` (crate-internal) sign in and store the next step, for every library call and so every route.
   - **C3's and C7's steps have their library calls too:** `signin::verify_email(request, code)`, `signin::magic_code(request, code)`, `signin::send_magic_code(request, email)` (with `.invitation_token(..)` and `.return_to(..)`) and `signin::select_organization(request, organization_id)`. Their routes are now thin: they validate, throttle, check the step (`409`/redirect for another step), call the library, and answer through one helper (`answer` in `src/routes/signin/mod.rs`): an error that ended the pending sign-in is "start again" on the login page, and `sso_required` and auth methods go through C7's `elsewhere`. C3's `answer_grant`, `signed_in`, `next_step`, `step_response` and `code_failed` are gone; the wrong-code count lives in the library (`signin::codes`). A library caller gets that error as `SignInError::TooManyAttempts` or `PendingExpired` (`ends_pending()` is true; the state is already forgotten). No pending sign-in on the call's step is `PendingExpired` too.
   - A `return_to` on another origin is a `500` (the app's bug), checked before WorkOS is called.
   - The call doesn't throttle, like Laravel's `Auth::attempt`; the route does.
   - **`sso_required` and auth methods are errors in the library** (`SignInError::SsoRequired`, `AuthMethodsRequired`), not an `Outcome`: the app's handler decides, and the routes follow them with `elsewhere`. A later version may add an `Outcome` for the SSO redirect.
   - A failure on the app's side inside a library call (the user store, a listener, no session, a cross-origin `return_to`) is C5's `SignInError::Framework`.
3. **`PendingSignIn`, the props contract** (§4.3): an extractor whose `Serialize` output is the props the app passes to `inertia::render`. It covers the step, the email, the factors, the organizations, the TOTP QR code, the allowed methods, and whether sign-up and magic codes are on. The pending token is never serialized.

Rejected:
- **Headless JSON only.** The app would re-implement step routing, throttling and error mapping, which is the hard part.
- **Shipping React pages.** That ties the crate to Inertia + React + a CSS stack, and ludus's pages are Portuguese and domain-specific anyway.
- **Rendering the pages from the crate** (`inertia::render("Auth/Login")` with fixed component names). That's half of each option above. Instead, the app tells the crate where its pages are (§3.2).

---

## 3. Routes

### 3.1 Route table

The routes are registered by the provider in the `web` group, under `WORKOS_SIGNIN_PREFIX` (default: `WORKOS_PREFIX`, i.e. `/workos`).
- Paths and request fields follow Fortify (`/login`, `/register`, `/forgot-password`, `/reset-password`, `/two-factor-challenge`, `/email/verification-notification`).
- The WorkOS-only steps get plain paths.
- All POSTs are CSRF-protected by the `web` group. All except `/reset-password` and `DELETE /pending` also carry `RedirectIfAuthenticated` (Fortify's `guest`).

| Method | Path | Request (validated input) | Success | "Next step" outcomes | Errors (field) |
| --- | --- | --- | --- | --- | --- |
| GET | `/login` (exists) | query: `provider` (allow-listed), `connection_id`, `organization_id`, `login_hint`, `domain_hint`, `screen_hint`, `invitation_token` | redirect to WorkOS (302, or 409 + `X-Inertia-Location`) | none | `provider` not allowed → `404`. **Changed:** `provider` defaults to `authkit` as today |
| GET | `/callback` (exists) | `code`, `state` | intended URL | **New:** continuation → pending state → step page | as today |
| POST | `/login` | `email`, `password`, `invitation_token?`, `signals_id?` | intended URL | `verify-email`, `two-factor`, `two-factor-enrol`, `organization`, `radar`, or `sso` (redirect to `GET /login?connection_id=`) | `email`: `auth.failed`, throttle, method disabled |
| POST | `/register` | `email`, `password`, `password_confirmation`, `first_name?`, `last_name?`, `invitation_token?`, `signals_id?` | intended URL (if no verification needed) | `verify-email` (the usual case), `two-factor-enrol`, `radar` | `email`: taken or invalid; `password`: strength `errors[]`; `404` when sign-up is off |
| POST | `/magic-code` | `email`, `invitation_token?`, `signals_id?` **(C8)** | redirect to the code page, flash `status = "We sent a code to your email."` | `magic-code` | `email`: throttle (never "unknown email") |
| POST | `/magic-code/verify` | `code` (pending step `magic-code`) | intended URL | any continuation | `code`: invalid or expired; the 3rd wrong code → back to login. **(C3)** No `email` field: it comes from the pending state, so the wrong-code count can't be skipped by posting an email without one |
| POST | `/email/verify` | `code` (pending step `verify-email`) | intended URL | `two-factor*`, `organization` | `code`: invalid or expired; expired pending → back to login |
| POST | `/email/verification-notification` | none (pending step `verify-email`) | back, `status = "verification-link-sent"` (Fortify's value); JSON `202` (Fortify) | none | `code`: throttle |
| POST | `/two-factor-challenge` | `code` (pending `two-factor` or `two-factor-enrol`) | intended URL | `organization` | `code`: invalid |
| POST | `/organization` | `organization_id` (pending `organization`; must be one of the listed IDs) | intended URL | `two-factor*` (org MFA policy) | `organization_id`: not offered |
| POST | `/radar-challenge` | `code` (pending `radar`) | intended URL | any continuation | `code`: invalid. **(C8)** Built (`routes::radar_challenge`); five codes a minute per email; a block is `email` on the login page |
| DELETE | `/pending` | none | back to the login page, pending state forgotten ("use another account") | none | none |
| POST | `/forgot-password` | `email` | back, `status = passwords.sent` **always** | none | `email`: throttle only (`passwords.throttled`) |
| POST | `/reset-password` | `token`, `email?`, `password`, `password_confirmation` | redirect to the login page, `status = passwords.reset` | none | `password`: strength; `email`: `passwords.token` (bad, used or expired token) |
| POST | `/logout` (exists) | none | as today | none | none |

Notes on the table:
- **JSON.** A request that expects JSON (`expects_json()`) gets:
  - `200 {"next": null, "redirect": "<url>"}` on success;
  - `200 {"next": "<step>", …}` (the `PendingSignIn` props) for a continuation, which is Fortify's `{two_factor: true}` pattern generalised;
  - `422 {message, errors}` on errors (the framework's shape);
  - `201` for `/register` when it signs the user in (Fortify).
  - **(C5)** `200 {"message": <status>}` for `/forgot-password` and `/reset-password`, which sign no one in (Fortify's `SuccessfulPasswordResetLinkRequestResponse` and `PasswordResetResponse`).
- **SSO and auth-method errors carry no pending token.**
  - On `sso_required`, POST `/login` redirects to WorkOS's SSO through the first connection, with `login_hint=<email>`. **(C7)** Straight to WorkOS's authorization URL (a new `LoginState`, the same `return_to`), not through `GET {prefix}/login?connection_id=`: that link is a `404` unless `WORKOS_SIGNIN_SSO=true` (§3.3), which is off by default. The connection ID comes from WorkOS, not the visitor, so the allow-list doesn't apply. Inertia gets the `409` location; JSON gets `200 {"next": "sso", "redirect": url}`.
  - On `organization_authentication_methods_required`, it answers `invalid!(email => "Your organization requires a different sign-in method.")` and flashes `auth_methods`, which `props` exposes as `auth_methods` so the page shows only the allowed buttons. JSON gets `next: "methods"`. **(C7)** The pending sign-in is forgotten and the redirect goes to the login page, not `back()`; JSON is `422 {message, errors, "next": "methods", auth_methods}`. The page has no connection IDs for SSO buttons here (the body's `sso_connection_ids` aren't exposed): an organization-SSO button is `GET {prefix}/login?organization_id=…` and needs `WORKOS_SIGNIN_SSO` or AuthKit.
  - **(C7)** The same answers apply on every route that calls WorkOS and on the callback: `elsewhere` in `src/routes/signin/mod.rs`. **(C2)** The routes reach it through `answer`, so the code steps, `POST /organization` and `POST /login` all get them, and the callback calls it directly. From `POST /login`, `login_hint` is the email typed and the SSO login lands on the intended URL (the callback reads only its login's previous URL, so the route passes the intended one, leaving it in the session).
- **(C4) `POST /register`** is registered with `WORKOS_SIGNIN_REGISTER=true`, or with `WORKOS_SIGNIN_INVITATIONS=true` alone (then a request without an `invitation_token` is a `404`, as when neither is on). The handler is `routes::sign_up` (`routes::register` is the route registrar). It throttles 5 a minute per IP (`workos:register:{ip}`, every attempt counts), a field error on `email`. A posted `email_verified` is ignored. `POST /login` takes `invitation_token` too, with `WORKOS_SIGNIN_INVITATIONS`.
- **(C2) `DELETE /pending`** answers `303` to the login page (`303` so a browser or Inertia follows with a `GET`), or `204` to JSON. It stays registered when `WORKOS_SIGNIN_PASSWORD=false`; `WORKOS_SIGNIN_ROUTES=false` removes it with the others.
- **`remember`.** The `remember` checkbox is **not supported**. The framework's remember cookie would bring a user back without WorkOS tokens, and so without a `Member`. The session's life is the Laravel session plus WorkOS's refresh-token lifetime (dashboard setting). **(Deviation from Breeze)**, recorded in §11.
- **Success redirect.** Success uses `Redirect::intended(WORKOS_HOME)`, Breeze's `redirect()->intended(...)`, not the callback's "previous URL". For a POST from the login page, the previous URL *is* the login page, while `Authenticate` already stored the intended URL. The `GET /login` path keeps PHP's previous-URL rule.

### 3.2 Where the steps' pages are

The app registers its pages in config. The crate redirects to them and never renders them.

| Config (`WorkosConfig.signin.pages`) | Env | Default | Used for |
| --- | --- | --- | --- |
| `login` | `WORKOS_SIGNIN_LOGIN_PAGE` | the app's `#[auth::page(login)]` route, else `/login` | errors without a step, expired pending, `DELETE /pending` |
| `verify_email` | `WORKOS_SIGNIN_VERIFY_EMAIL_PAGE` | the app's `#[auth::page(verification_notice)]`, else `login` | step `verify-email` |
| `magic_code` | `…_MAGIC_CODE_PAGE` | `login` | step `magic-code` |
| `two_factor` | `…_TWO_FACTOR_PAGE` | `login` | steps `two-factor`, `two-factor-enrol` |
| `organization` | `…_ORGANIZATION_PAGE` | `login` | step `organization` |
| `radar` | `…_RADAR_PAGE` | `login` | step `radar` |
| `reset_password` | `…_RESET_PASSWORD_PAGE` | the app's `#[auth::page(reset_password)]`, else `/reset-password` | the link in app-sent reset emails (`?token=`) |

Every step falls back to the login page, so the smallest app has **one** page component that switches on `pending.step`. The marks are read from `AuthConfig`'s `Debug` output, like `mark_login_page` already does (FW-12). There's no new hidden API.

### 3.3 OAuth and SSO buttons

The buttons are links to the existing `GET {prefix}/login`:
- `?provider=GoogleOAuth` for social login;
- `?connection_id=conn_…` or `?organization_id=org_…` for SSO.

The route changes in three ways, all only with the `signin` feature (a hosted-only build keeps today's route exactly, including its `organization_id` passthrough). **(C7)** As built:
- No `provider` (or an empty one) means `authkit`, as today.
- `?provider=` not in `WORKOS_SIGNIN_PROVIDERS` is a `404`. `provider=authkit` keeps `organization_id`; a direct provider drops it and any `connection_id`.
- `?connection_id=` without a `provider` needs `WORKOS_SIGNIN_SSO`, and goes alone.
- `?organization_id=` without a `provider` goes through AuthKit when `authkit` is allowed (as today), else straight to the organization's SSO when `WORKOS_SIGNIN_SSO` is on, else `404`. So direct organization SSO is for apps that turned hosted AuthKit off.
- `invitation_token` isn't passed: the SDK's PKCE URL helper has no such field. C4 appends it if it's needed. **(C4)** It does, with `WORKOS_SIGNIN_INVITATIONS=true` only: `?invitation_token=` is appended to the authorization URL, whatever the provider or connection. Without the setting (and without the feature) the route ignores it, as today.

The design's three changes:
- It accepts `provider` only from `WORKOS_SIGNIN_PROVIDERS` (default: `authkit` only), and `connection_id` only when `WORKOS_SIGNIN_SSO=true`. Otherwise a crafted link could pick any connection the environment has. Unknown values are a `404`. `organization_id` with `provider=authkit` stays allowed as today.
- It sends exactly one connection selector, as WorkOS requires: `provider`, else `connection_id`, else `organization_id` with `provider=authkit`, as today.
- It keeps PKCE, `state` and the previous URL unchanged. The callback is the same route.

The callback's one change: when `authenticate_with_code` fails with a continuation body, the callback stores a `PendingSignIn` and redirects to the step page, instead of `Error::Callback` (400). This can only happen for a direct provider or connection. Hosted AuthKit (`provider=authkit`) handles verification and MFA in its own UI before it returns a code. So the change compiles only with `signin`, and a hosted-only app is unaffected.

**(C7)** As built:
- The pending state's `return_to` is the login's previous URL, so a Google user who verifies their email lands where the login started, as PHP's callback would.
- `sso_required` and `organization_authentication_methods_required` from the code exchange get §3.1's answers (a login through the named connection; the login page with the allowed methods). A Google sign-in for an email on an SSO domain is the realistic case.
- Every other error keeps today's answer.

---

## 4. Pending authentication

### 4.1 What is stored

```rust
// session key "workos_pending" (session-laravel). Never serialized to the client.
#[derive(Serialize, Deserialize)]
pub(crate) struct PendingState {
    step: Step,                                   // VerifyEmail | MagicCode | TwoFactor | TwoFactorEnrol | Organization | Radar
    token: Option<SecretString>,                  // pending_authentication_token (None for MagicCode)
    email: String,
    user_id: Option<String>,                      // from the error's `user`
    email_verification_id: Option<String>,
    factors: Vec<Factor>,                         // {id, kind}
    challenge_id: Option<String>,                 // TOTP challenge, created lazily (§5.6)
    enrolment: Option<TotpEnrolment>,             // {qr_code, secret, uri}: only for TwoFactorEnrol
    organizations: Vec<Organization>,             // {id, name}
    radar_challenge_id: Option<String>,
    radar_auth_attempt_id: Option<String>,        // threaded from create_user / create_magic_auth
    invitation_token: Option<SecretString>,       // re-sent where the grant accepts it
    return_to: Option<String>,                    // library callers (§2); same-origin; else Redirect::intended
    created_at: i64,                              // unix seconds
    failures: u8,                                 // wrong codes on this pending state
}
```

### 4.2 Lifecycle

- **Created** by any continuation error, from POST `/login`, `/register`, `/magic-code/verify`, `/organization` or the callback.
  - A new continuation replaces the old state: one pending sign-in per session.
  - **No `session.regenerate()` here.** It would rotate the CSRF token mid-flow, and a `fetch` client that read `<meta name="csrf-token">` would get a `419` on the code POST. Fixation protection comes from the final login's regenerate (as today). A fixated session at the pending step gains an attacker nothing without the one-time code.
- **Expiry.** The state expires **15 minutes** after `created_at`. **(C0)** WorkOS doesn't state the pending token's lifetime; the spike found it still working after 11 minutes, and verification codes and reset tokens last 15. A shorter limit would end sign-ins WorkOS still accepts. A magic code (10 minutes, per the docs; **(Live)** measured 600 s, and a TOTP challenge also lasts 600 s, §5.6) just fails at WorkOS with `invalid_one_time_code` once it's stale.
  - The framework has no per-value session TTL, so every read checks the age, and an expired state is forgotten.
  - WorkOS's `invalid_pending_authentication_token` has the same effect: forget the state, then redirect to the login page with `email => "Your sign-in expired. Please start again."`.
- **Resumed** only by the step's own route, which checks that `step` matches (otherwise `409`, JSON, or a redirect to the right page).
- **Counting failures.** Each wrong code increments `failures`. At 3, or on WorkOS's `one_time_code_too_many_attempts`, the state is forgotten. **(C0)** 3, not 5: WorkOS itself refuses the pending sign-in after 3 wrong codes. WorkOS also limits `authenticate` to 10 per minute per email or challenge.
  - **(Live)** WorkOS's lock is per code or challenge, not per pending sign-in: the 4th wrong code answers `one_time_code_too_many_attempts`, and a resend, a new magic code or a new TOTP challenge starts over. The crate's own count of 3 per pending state stays, so it ends the sign-in before WorkOS locks; a verification resend resets both, matching WorkOS. No `429` came after 40 wrong passwords (`docs/research/live-signin.md`).
- **Removed** by `pull` *before* `SessionLogin::sign_in` on success. The login regenerates the session after that, as today. It is also removed by `DELETE /pending`, by logout (which invalidates the session), and by a new sign-in attempt.
- **Sealed mode** (v0.3) stores the same struct in a sealed `wos-pending` cookie, which is the plan's existing name for the login state (PLAN §1.5). Nothing else changes.

### 4.3 `PendingSignIn`: the extractor and the props contract

```rust
async fn login_page(pending: Option<PendingSignIn>, request: Request) -> laravel::Result<Page> {
    let props = laravel_workos::signin::props(&request, pending.as_ref()).await?;
    inertia::render("Auth/Login", props)   // {step, email, factors, organizations, totp, methods, can_register, …}
}
```

`signin::props` serializes to the following shape, a stable contract that's documented and snapshot-tested:

```json
{
  "step": "two-factor-enrol",
  "email": "ada@example.com",
  "expires_at": 1765190000,
  "factors": [],
  "organizations": [],
  "totp": { "qr_code": "data:image/png;base64,…", "secret": "JBSW…", "uri": "otpauth://…" },
  "methods": { "password": true, "magic_code": true, "register": false, "reset_password": true,
               "providers": ["GoogleOAuth"], "sso": false },
  "auth_methods": null
}
```

- `step` is `null` when nothing is pending.
- **(C1)** `Option<PendingSignIn>` is `None` when nothing is pending or it expired (an expired state is forgotten on read). The required `PendingSignIn` redirects to the login page instead.
- **(C1)** `methods.providers` lists the whole allow-list, `authkit` included; the page decides which buttons to draw.
- **(C1)** The login-page default comes from `WORKOS_SIGNIN_LOGIN_PAGE`, else `/login`. Reading the app's `#[auth::page(..)]` marks for the defaults (§3.2) lands with the routes in C2.
- **(C2)** It didn't: a mark can't be turned into a URL with public API. `AuthConfig`'s `Debug` names the marked handler, but the registry's login page is crate-private and `url::route` needs the handler itself (FW-16). The defaults stay `WORKOS_SIGNIN_*_PAGE`, else `/login` (Breeze's path, and ludus's). An app whose login page is elsewhere sets `WORKOS_SIGNIN_LOGIN_PAGE`.
- `totp` is present only for `two-factor-enrol`. It is created on the first read (§5.6) and is never flashed or logged.
  - **(C6)** `signin::props` is that first read: it enrols the factor and stores it in the pending sign-in, so a reload shows the same QR code. A JSON client gets it in the continuation's own `200 {"next": "two-factor-enrol", …}`, whose body is these props. `PendingSignIn::totp()` stays `None` until then, so pages read `totp` from the props. `TotpEnrolment`'s `Debug` hides all three fields.
- `auth_methods` carries the flashed `organization_authentication_methods_required` payload.

---

## 5. Flows

Every grant call passes `ip_address = request.ip()` (honours `TRUSTED_PROXIES`) and `user_agent`, and passes `signals_id` when the form sends one (Radar's browser package). On success, every grant runs `complete_sign_in(parts, AuthenticateResponse)`, extracted from `routes/callback.rs`:
- `Claims::decode_unverified`;
- `Profile::from(user)`;
- `SessionLogin::sign_in`, which syncs the store, fires `UserRegistered` for a new user, and logs the guard in (which regenerates the session);
- `session.put("workos", TokenSet)`;
- `SignedIn`;
- a redirect to the pending state's `return_to` if set, else `Redirect::intended`.

### 5.1 Password sign-in (Breeze's `LoginRequest`)

1. Validate `{email (lowercased), password}`.
2. `rate_limit::check("workos:login:{email}|{ip}", 5/min)`. A failure is `invalid!(email => "Too many login attempts. Please try again in {n} seconds.")` (`auth.throttle`).
3. `authenticate_with_password`.
   - On `invalid_credentials`, or on any not-found or unknown-user code: `rate_limit::hit`, then `invalid!(email => "These credentials do not match our records.")` (`auth.failed`). It's the same message whether the email exists or not.
   - On a continuation: §4.
   - On success: `rate_limit::clear`, then `complete_sign_in`, then `Redirect::intended`.

**(C2)** As built:
- The key is `workos:login:{email}|{ip}`, five **failed** attempts a minute (`check`, then `hit` only on `invalid_credentials`). A correct password that leads to a step clears the count too, as Breeze clears it once `Auth::attempt` succeeds.
- The throttle answer, from the app or from WorkOS (`429`, with its `Retry-After`), is `email => "Too many login attempts. Please try again in N seconds."`, `N` rounded up.
- `Redirect::intended` is the crate's own: the framework's takes a fallback *handler*, and `WORKOS_HOME` is a URL. It pulls `url.intended` (same-origin only), else `WORKOS_HOME`.
- A new attempt forgets any pending sign-in first.

### 5.2 Sign-up (`register`)

- **Off by default** (`WORKOS_SIGNIN_REGISTER=false` → the route is not registered).
  - The docs say a disabled dashboard "Sign up" toggle blocks registration "through AuthKit or the API". They don't say `POST /users` (an API-key call) is blocked.
  - So the crate never offers sign-up unless the app asks for it. The C0 spike checks the toggle.
- **Steps:**
  1. Validate:
     - `email`: required, email, lowercased;
     - `password`: required, `confirmed`;
     - `first_name` and `last_name`: optional.

     There are no local strength rules: WorkOS's policy is authoritative. Its `password_strength_error.errors[]` become `password` field errors, keeping each failed rule's message.
  2. Throttle `Throttle::per_minute(5).by(ip)`.
  3. `create_user` with `password`, `ip_address`, `user_agent` and `signals_id`.
     - **The duplicate-email case** (`email_already_in_use`, `email_not_available`, or a `user_creation_error` on `email`) becomes `invalid!(email => "The email has already been taken.")`. That's Breeze's `unique` rule, which also tells the visitor the account exists. Sign-up enumeration can't be hidden without owning the email that says "you already have an account", and WorkOS has no such email. The throttle limits the damage; recorded in §11.
  4. `authenticate_with_password` with the same credentials and the `radar_auth_attempt_id` from step 3. The usual result is `email_verification_required` → step `verify-email`.
- **Invitation sign-up:** a valid invitation opens sign-up even when the toggle is off ([WD] invitations), so `/register` with an `invitation_token` is allowed even when `register` is off **if** `WORKOS_SIGNIN_INVITATIONS=true`. **(C0) Sending an invitation creates the WorkOS user at once** (unverified, no password), so `create_user` for that email fails with `email_not_available`. The flow is therefore:
  1. `find_invitation_by_token`: state `pending`, and the form's email equals the invitation's (else `invalid!(email => …)`);
  2. find the invited user (`list_users { email }`) and `update_user { password, first_name, last_name }`;
  3. the password grant with `invitation_token`. Within 10 minutes of the invitation email, WorkOS skips email verification; after that, expect `email_verification_required`. The invitation is accepted at this grant, and stays accepted through a following continuation (measured with organization selection).

  Step 2 sets a password on an existing account. It is safe only because the token proves the address: the crate never calls `update_user` without step 1 succeeding for that exact email.
- **App-vouched sign-up:** `signin::register(.., email_verified: true)` is library-only, never a route. A visitor must not be able to claim an unverified address. Ludus uses it from its invite pages (§10).
- **(C4) As built** (`src/signin/register.rs`):
  - Plain: `create_user { email, password, first_name?, last_name?, ip_address, user_agent }` (blank names left out), then the password grant with its `radar_auth_attempt_id`.
  - Invitation: `find_invitation_by_token` (state `pending`, same email ignoring case: else `InvalidInvitation` / `InvitationEmailMismatch`, both on `email`), then `list_users { email }`, then `update_user { password, names }`, then the grant with the token. **An invited email whose user is already verified is `EmailTaken`**: that's an account someone uses, not the invitation's placeholder, so a sign-up form never replaces its password; the person signs in with `POST /login` and the token instead. If `list_users` finds no one (the user was deleted since), it falls back to `create_user` (unverified) and the grant with the token.
  - Vouched: `create_user { email_verified: true, … }`, then the grant: no verify step. With an invitation too, `update_user` also sets `email_verified: true`.
  - The grant answers like `signin::password`: signed in (JSON `201` on the route, Fortify), or a step whose pending state keeps the invitation token and the checked invitation, for `InvitationAccepted` when the step finishes.

### 5.3 Magic code

- **`POST /magic-code`:**
  1. Throttle `workos:magic:{email}` 1 per 60 s plus `ip` 6/min (WorkOS: 3/60 s per email).
  2. `create_magic_auth { email, invitation_token, ip_address, user_agent, locale }`.
  3. Store a `MagicCode` pending state (no token; it keeps `email` and `radar_auth_attempt_id`).
  4. Always answer "We sent a code to your email." **Enumeration-safe:** a WorkOS refusal for an unknown email, with sign-up off, gives the same answer.
- **Off unless `WORKOS_SIGNIN_MAGIC_CODE=true`.** The docs say magic auth signs users up too, so it falls under the same rule as `register`. The spike checks whether an unknown email is refused when the sign-up toggle is off. If it isn't, the crate documents that magic codes imply sign-up.
- **`POST /magic-code/verify`:** `authenticate_with_magic_auth { email (from pending), code }`.
  - **(Live)** The emailed code proves the address: an unverified user's magic grant verifies the email and goes straight on (to MFA on staging), with no `verify-email` step. An email without a WorkOS user answers `404 entity_not_found`.
- **(C3) As built:**
  - The throttle keys are `workos:magic:{email}` (1 a minute) and `workos:magic-ip:{ip}` (6 a minute); both give a field error on `email`.
  - "Enumeration-safe" means **every WorkOS `4xx` except `401` and `429` answers "sent"**, with a `MagicCode` pending state stored all the same and a warning logged. What WorkOS answers for an unknown email with sign-up off isn't measured (Magic Auth was off on staging), so the route doesn't depend on the code. A `429` is the throttle message; a `401` (bad API key) and a `5xx` keep the crate's status. The cost: with Magic Auth turned off in the dashboard, every visitor is told a code was sent, and the log says why not.
  - On verify, an unknown email (`invalid_credentials`, or a `404`) reads as a wrong code, so the step can't tell accounts apart either.
  - The magic step counts wrong codes like the verify step (§4.2). A new `POST /magic-code` replaces the state, so its count starts over.
  - `invitation_token` passes through only with `WORKOS_SIGNIN_INVITATIONS=true` (unchecked here: C4 adds `find_invitation_by_token`). **(C4)** It is checked before WorkOS sends a code: a bad token or another email is a field error on `email`, not "sent" (the token is the visitor's own secret, so it reveals nothing about accounts).

### 5.4 Email verification

- **Entered** from `email_verification_required`, after password sign-in, sign-up, a magic code or OAuth. **(Live)** Not after a magic code: it verifies the email itself (§5.3).
  - When WorkOS sends emails (the default), WorkOS has already sent the code.
  - When the app sends them (§7), the crate calls `get_email_verification(email_verification_id)` and dispatches `EmailVerificationCodeCreated { email, code, expires_at }` for the app's mailer.
- **Code:** `authenticate_with_email_verification { code, pending_authentication_token }`.
- **Resend:** `send_verification_email(user_id)`, the user ID read from `get_email_verification(email_verification_id)` (**(C0)** the continuation body has no `user`), throttled to 1 per 60 s per user (WorkOS: 3/60 s), with Fortify's `status = "verification-link-sent"`. **(C0)** A resend restarts the pending state's 15 minutes (`created_at = now`): the old pending token accepts the new code (measured at 17 minutes, after the first code had expired).
- **(Live)** The resend's new code lives under a new verification ID that WorkOS doesn't return. `GET email_verification/{old id}` keeps answering the old, now invalid, code. The old pending token accepts the newest code, and a resend lifts WorkOS's lock (it locks per code).
- **(C3) As built:** the resend also resets the wrong-code count, since there's a new code. Whether WorkOS's own 3-wrong-codes lock counts per code or per pending token isn't measured; either way the crate forgets the state when WorkOS answers `one_time_code_too_many_attempts`. The throttle key is `workos:verify:{user_id}`, a field error on `code`. The user ID is cached in the pending state after the first lookup.

### 5.5 Organization selection

Organization *switching* is out of scope (Q5). Selection at sign-in is not, because a user who belongs to several organizations can't sign in without it.
1. Store `organizations`.
2. `POST /organization {organization_id}` must be one of them.
3. `authenticate_with_organization_selection`.

`Member::organization()` then holds the chosen one, as today. **(Live)** With MFA required, the selection comes after the TOTP step, and the grant signs in to the chosen organization with its role.

**(C7)** As built (`routes::select_organization`):
- An ID the pending state didn't list is `validation.in` on `organization_id`, without asking WorkOS; a missing one is the framework's `required`. The pending state stays for another try.
- The organization's policies can answer the selection with a continuation (MFA: the next step keeps `return_to` and the invitation), with `sso_required` or with `organization_authentication_methods_required` (§3.1).
- A step mismatch redirects to the pending step's page (JSON: `409 {"next": step}`); nothing pending redirects to the login page with "Your sign-in expired" (§4.2). This is C3's `pending_on` guard, shared by every step route.

### 5.6 TOTP

- **`mfa_challenge`:**
  - Store `factors`.
  - On the first read of the step (the extractor or the POST), call `challenge_factor(factors[0].id)` and store `challenge_id`. It's created lazily and once per pending state, so reloading the page doesn't create challenges.
  - `POST /two-factor-challenge {code}` → `authenticate_with_totp { code, pending_authentication_token, authentication_challenge_id }`.
- **`mfa_enrollment`:**
  - On the first read, call `create_user_auth_factor(user_id, {type: "totp", totp_issuer: APP_NAME, totp_user: email})`.
  - Store the returned `qr_code`, `secret`, `uri` **and the challenge it returns**. Using that challenge directly with the TOTP grant is an inference from the reference, and the spike checks it. Fallback: `challenge_factor` on the new factor.
  - Same POST as a challenge. One factor per pending state: a retry after expiry starts over, and a factor left from an abandoned enrolment stays in WorkOS. The docs give no "unverified factor" state, so recorded as a known wart.
- **Out of scope:** recovery codes (WorkOS has none for AuthKit) and SMS (a separate, US-only API).

**(C6)** As built (`signin::two_factor(request, code)`, route `routes::two_factor_challenge`):
- **The challenge is created by the first code posted, not by reading the page.** A TOTP challenge shows the visitor nothing, so the page makes no WorkOS call; the challenge is stored before the grant, so a wrong code, a throttle or an outage never costs a second one.
- **The enrolment is created by the step's first `signin::props`** (the QR code must be on the page before a code can exist), or by the first code if no page read it. `totp_issuer` is `APP_NAME` (`laravel::config().app.name`) and `totp_user` the email. The enrolment's own challenge is used for the grant; `challenge_factor` is never called on that step. The new factor is also kept in `factors`, so the spike's fallback (`challenge_factor` on it) is one line if the live run needs it.
- One route for both steps, `POST {prefix}/two-factor-challenge {code}` (Fortify's path and field; no `recovery_code`). It answers like the other code steps: a wrong code is a field error on `code`, the 3rd ends the sign-in (C3's count, in `codes::answer`), a dead token or WorkOS's own lock is "start again", and a continuation (an organization to pick) is the next step.
- **Throttle (new):** five codes a minute per email (`workos:two-factor:{email}`), Fortify's `two-factor` limiter (5 a minute per login). Without it, a visitor who knows the password could restart the sign-in after every 3 wrong codes.
- ~~Modelled on the reference, not measured~~ **(Live) Measured:** a wrong TOTP code is `400 invalid_one_time_code`, and the enrolment's challenge works with the TOTP grant.
  - WorkOS locks a **challenge** after 3 wrong codes (the 4th is `one_time_code_too_many_attempts`). A new challenge on the same pending token starts over, so the crate's end-at-three plus its throttle is the real limit.
  - **A challenge lasts 10 minutes, the pending sign-in 15.** A code on an expired challenge is `400 one_time_code_expired`. The crate kept the dead challenge, so a visitor who came back to the QR code after 10 minutes could never finish. `signin::two_factor` now answers `one_time_code_expired` with a new `challenge_factor` on the factor (it works on a just-enrolled one) and sends the same code once more.
  - **An abandoned enrolment** leaves no listed factor (`GET …/auth_factors` shows only verified ones), and the next sign-in is `mfa_enrollment` again, so §13's "known wart" is invisible to the user.

### 5.7 Password reset (folds W6's reset into this work)

- **`POST /forgot-password {email}`:**
  1. Throttle `workos:reset:{email}` 1 per 60 s (the framework broker's 60 s) plus `ip` 6/min. **(C5)** Both with `rate_limit::attempt`, so every request counts, for known and unknown emails alike. Over either limit is `invalid!(email => "Please wait before retrying.")` (Breeze's `passwords.throttled`), where Laravel Rust's broker silently skips the send; WorkOS's own `429` (3/60 s per email) gets the same message.
  2. `reset_password { email, locale }`.
  3. **Always** answer `passwords.sent` ("We have emailed your password reset link."), for found and unknown emails alike. Laravel Rust's `Passwords::send_reset_link` is also silent for unknown emails; **(deviation)** from Breeze, which reveals. **(C5)** WorkOS's `404 entity_not_found` for an unknown email is swallowed inside the reset call; `classify` still treats a `404` on other sends as a server error.
  4. When the app sends emails, dispatch `PasswordResetLinkCreated { email, token, url }`. The `url` is the app's `reset_password` page with `?token=`, not WorkOS's `password_reset_url`. **(C5)** The page is `WORKOS_SIGNIN_RESET_PASSWORD_PAGE`, else `/reset-password`, made absolute with `url::to`; the app's `#[auth::page(reset_password)]` mark isn't read, since Laravel Rust's reset page takes the token as a route parameter. The event's `Debug` hides `token` and `url`. Nothing is dispatched for an unknown email.
  - **(C5)** It stays guest-only (`RedirectIfAuthenticated`). A signed-in member's "email me a reset link" (W6's stub, now removed) is the app's own handler calling `signin::send_reset_link(&request, &member.email)`.
- **`POST /reset-password {token, password, password_confirmation}`:** `confirm_password_reset { token, new_password }`.
  - On success: redirect to the login page with `passwords.reset`. The user is **not** signed in, because WorkOS just revoked all their sessions, and Laravel Rust's broker doesn't log in either.
  - If the user is currently signed in to this browser, the next refresh logs them out (Q15). This needs no special code. **(C5)** So a browser stays signed in until its access token next refreshes (about five minutes at most), not until the next request; the fake answers the old refresh token with the spike's `400 invalid_grant` "Session has already ended.", and the test checks the logout and `SessionInvalidated { reason: RefreshTokenRevoked }`.
- **Errors:** `password_reset_error.errors[]` → `password`. A bad or expired token → `invalid!(email => "This password reset token is invalid.")` (`passwords.token`).
- **(Live)** `signin::reset_password`'s `Profile` now says `email_verified: true` on success: WorkOS's answer carries the pre-reset user, though it verified the address. A sign-in after a reset skips the verify step.
- **The WorkOS dashboard's "password reset URL"** must point at the app's reset page whatever sends the email. Otherwise WorkOS's own email links to AuthKit's page. The README says so.

W6's other passthroughs (email change, account deletion) stay W6 and reuse §6's error mapping.

### 5.8 Invitations

The crate doesn't send WorkOS invitations: that's an admin action in the app, and the SDK call is one line. It *accepts* them:
- An `invitation_token` is accepted by POST `/login`, `/register`, `/magic-code`, and `GET /login` (as the authorize parameter).
- It is checked with `find_invitation_by_token` (state `pending`; the email must match for consumer domains, which WorkOS enforces anyway), kept in the pending state, and re-sent on every grant that takes it. **(C0)** Re-sending is harmless but unnecessary: the invitation is accepted at the first grant, and a continuation completed without the token still leaves it accepted with its membership active.
- **Organization invitations** become a membership with `role_slug` on acceptance. That's WorkOS's job, and the role reaches `Member` through the token's `role` claim as today.
- **The dashboard's "user invitation URL"** points at an app page that reads `invitation_token` and renders sign-up or sign-in with it. `PendingSignIn` exposes `invitation: {email, organization_id}` from `find_invitation_by_token`, so the page can prefill the email.
- **Event:** `InvitationAccepted { invitation_id, organization_id, workos_id, user_id }` fires after `SignedIn` when a token was used. It's the hook for an app that assigns local roles on acceptance. **New event;** PHP has none.
- **(C4) As built:**
  - `signin::invitation(token)` returns the pending invitation (`Invitation { id, email, organization_id, role_slug, expires_at }`) for the app's invite page, instead of a field on `PendingSignIn` (the page has the token in its query, not a pending sign-in).
  - `register`, `password` and `send_magic_code` each check the token first; nothing that uses it (least of all `update_user`) runs before the check passes.
  - The checked invitation rides in the pending state (`PendingState.invitation`), so `InvitationAccepted` fires from whichever step finishes the sign-in (`outcome::finish` reads it; a first call that signs in at once passes it to `finish_with`). The event is `signin::InvitationAccepted`.
  - The role isn't read from the invitation: it reaches `Member::role()` through the token's `role` claim, as designed.
  - **(C9)** `GET /login?invitation_token=` dispatches `InvitationAccepted` too, so both paths match. With `WORKOS_SIGNIN_INVITATIONS=true`, the login looks the invitation up when it starts and carries it in `LoginState`; the callback dispatches the event after `SignedIn`, and a continuation hands it to the pending state, so the step that finishes dispatches it. The lookup is a WorkOS call any guest can trigger, so it is limited to six a minute per IP (`workos:invitation:{ip}`); over that, nothing is looked up. A token that isn't looked up, or doesn't look up (unknown, no longer pending, WorkOS failing), still goes to WorkOS unchecked, as before: the event is a hook, not a gate. On every path the event fires only when the user who signed in has the invited email (the custom routes checked it before the grant; AuthKit is trusted to accept an invitation only for its email, which isn't measured).
  - **(Live)** Measured end to end. `POST /register` with a fresh invitation signs in with the invitation's organization and role and no verify step; 11 minutes later it goes through `verify-email` first. A used token (`state: "accepted"`) and an unknown one (`404 entity_not_found`) are the same field error. `list_users { email }` is an exact, case-insensitive match. A weak password on `update_user` is `400 password_strength_error` with `errors[]`.

### 5.9 SSO-required, Radar, email completion

- **`sso_required`:** redirect to `GET /login?connection_id=…&login_hint=…` (§3.1). With several `connection_ids`, the first is used: WorkOS doesn't say how to choose, and a domain policy normally has one.
- **`organization_authentication_methods_required`:** see §3.1.
- **Radar** ([WD] radar-integration; preview):
  - `ip_address` and `user_agent` go on every call; `signals_id` passes through; `radar_auth_attempt_id` is threaded from `create_user` and `create_magic_auth`.
  - `radar_email_challenge` → step `radar` (WorkOS emails the code) → `authenticate_with_radar_email_challenge`.
  - `policy_denied` → `invalid!(email => "We couldn't sign you in. Please contact support.")`, logged with `radar_detection_id`.
  - `ip_address_required` → `500` (misconfiguration: the IP is always sent, so this means the proxy setup is wrong).
  - `radar_sms_challenge` (sign-up only, billed per SMS) is **not supported** in this design: it answers `invalid!(email => …)` and logs a warning. It can be added as a step later without changing the shape.
  - **(C8) As built:**
    - **`signals_id`** is `.signals_id(..)` on `signin::password`, `signin::register` and `signin::send_magic_code`, and an optional field on `POST /login`, `/register` and `/magic-code` (blank is left out). Where it goes follows WorkOS's examples: the password grant; `create_user` on sign-up, whose `radar_auth_attempt_id` the grant then carries **instead** of the signals (an invitation sign-up creates no user, so its grant takes the signals); `create_magic_auth` (the magic grant has no `signals_id` field). The code-step grants take neither.
    - **`radar_auth_attempt_id`** goes from `create_user` and `create_magic_auth` to the one grant that follows (C3 and C4 had built the threading; C8 tests the magic half). No later grant accepts it.
    - **The step:** `signin::radar_challenge(request, code)` and `POST {prefix}/radar-challenge {code}`, on C6's pattern: the pending sign-in keeps `radar_challenge_id`, a wrong code counts (the 3rd ends the sign-in, `codes::answer`), five codes a minute per email (`workos:radar:{email}`), a continuation after it (an organization) is the next step. **No resend:** the SDK has none for the email challenge (`create_radar_challenge` is SMS), so a visitor without the code starts again.
    - **`policy_denied`** is `SignInError::PolicyDenied`, now one that `ends_pending()`: on every route it is the login page with `email => "We couldn't sign you in. Please contact support."` (JSON `422`), the pending sign-in forgotten, and it isn't a failed attempt for the login throttle. **On `POST /magic-code` it still answers "sent"** (C3's enumeration rule: a Radar rule that fires only for existing accounts would otherwise tell them apart); the block is logged with `radar_detection_id`.
    - `ip_address_required` stays a `500` (C1's mapping, tested).
    - **Modelled, not measured** (Radar for the API is a preview, off on staging): the HTTP status of `radar_email_challenge` and `policy_denied` (the fake answers `403`), `policy_denied`'s body (the docs show none; the parser keys on `code`), the email code's lifetime and WorkOS's wrong-code limit for it.
- **`email_completion_required`** exists only in the SDK's OpenAPI models: no SDK method, and not in the docs. It's **not supported.** The crate logs it and falls back to hosted AuthKit (`GET /login?login_hint=…`), which handles every case.

---

## 6. Error mapping

This table maps WorkOS codes on **user-driven** routes. It deliberately differs from the callback's rule that "WorkOS 4xx = our bug = 500" (README, error statuses). On these routes, wrong credentials, weak passwords and bad codes are the visitor's doing. The codes come from the docs where they list them, otherwise from `workos::ErrorBodyCode` (OpenAPI-derived).

| WorkOS code (any status) | Answer | Field |
| --- | --- | --- |
| continuation codes (§1.1) | pending state + redirect, or JSON `next` | none |
| `invalid_credentials`, user not found (404) on `/login` | `auth.failed` + throttle hit | `email` |
| `email_password_auth_disabled`, `auth_method_disabled`, `authentication_method_not_allowed` **(C0)** (`error` field, 400, e.g. "Magic Auth is disabled.") | "This sign-in method isn't available." | `email` |
| `email_already_in_use`, `email_not_available`, `user_creation_error` with an email entry | `validation.unique` | `email` |
| `invalid_email` / `user_creation_error` with an invalid-email entry | `validation.email` | `email` |
| `password_strength_error`, `password_reset_error` (each `errors[]` entry) | WorkOS's message per rule | `password` |
| `invalid_one_time_code`, `one_time_code_expired`, `one_time_code_previously_used` | "The code is invalid or has expired." + `failures += 1` | `code` |
| `one_time_code_too_many_attempts` | forget pending; "Too many attempts. Please start again." | `email` (on the login page) |
| `invalid_pending_authentication_token` | forget pending; "Your sign-in expired. Please start again." | `email` |
| reset `invalid_grant` / `password_reset_token_not_found` **(C0)** (404, for a bad *or already used* token) | `passwords.token` | `email` |
| `invalid_organization_id` **(C0)** (400) | `validation.in`: "The selected organization is invalid." | `organization_id` |
| `invalid_request_parameters` with `errors: [{code: "email_required"}]` on `create_user` **(C0)** (422) | `validation.email` | `email` |
| `rate_limit_exceeded`, `too_many_requests` **(C0)** / HTTP 429 (`Retry-After: 600` seen on `magic_auth`) | "Too many attempts. Please try again in {Retry-After} seconds." **(C5)** On a reset link: `passwords.throttled`, like the crate's own reset throttle (`SignInError::ResetThrottled`) | `email` or `code` |
| `policy_denied` | generic refusal, logged | `email` |
| `sso_required`, `organization_authentication_methods_required` | §3.1 | none / `email` |
| any other 4xx | `500`, as today (our bug: a bad key, a bad request) | none |
| 5xx, network, timeout | `502`/`503`/`504`, as today | none |

Implementation:
- A `SignInError` enum in `signin/error.rs` is built from `&workos::Error` **before** any `From<workos::Error> for crate::Error`. It parses `api.raw_body` into the crate's own `Continuation` structs, and implements `Into<laravel::Error>` via `InvalidInput`.
- The public `crate::Error` does not change. The callback calls `Continuation::from_workos(&error)` first, and only then `Error::from_code_exchange`.
- Messages are English Laravel defaults, overridable in config: `config.section_mut::<WorkosConfig>().signin.messages.failed = "…"` in `with_config`. Ludus needs Portuguese, and Laravel Rust 0.2's docs describe no translation layer. **(C1)** Config, not a `signin::messages(…)` service: `From<SignInError> for laravel::Error` is synchronous and can read config, but not resolve a container service.
- **(C1)** Some codes mean different things on different calls (a `404` is an unknown email on sign-in but a dead token on a reset; `invalid_grant` is a bad code on a step but a bad token on a reset), so the mapping takes the call's kind (`Action`: sign-in, code step, register, send, reset, organization).
- **(C2)** C5's `SignInError::Framework(laravel::Error)` also carries a failure on the app's side after WorkOS answered (the store, a listener, the session) or a misused call (no session, a cross-origin `return_to`), with its own status.
- **(C1)** `SignInError` deliberately isn't a `std::error::Error`: the framework's blanket `From<E: Error>` would turn it into a `500` on `?`. Its own `From<SignInError> for laravel::Error` keeps the field errors.

---

## 7. Who sends the emails

One environment-wide setting, `WORKOS_EMAILS=workos|app` (default `workos`), plus `WORKOS_LOCALE` (for example `pt-BR`, which the SDK's locale enums include).

| Email | `workos` (default) | `app` |
| --- | --- | --- |
| Magic code | WorkOS sends it, in `WORKOS_LOCALE` | `MagicCodeCreated { email, code, expires_at, workos_id }` from the `create_magic_auth` response **(C3: built, `signin::MagicCodeCreated`)** |
| Email verification | WorkOS sends it on the continuation | `EmailVerificationCodeCreated { email, code, expires_at }` (crate calls `get_email_verification`). **(C3) Not built:** the resend answers only `{user}`, with no new verification ID or code. **(Live)** And `get_email_verification` on the old ID returns the old, invalid code, so a resend's code can't be read through the API. `WORKOS_EMAILS=app` covers magic codes and resets only; an app that mails its own verification codes can't offer a resend |
| Password reset | WorkOS sends it; its link uses the dashboard's reset URL | `PasswordResetLinkCreated { email, token, url }` |
| Invitation (accepting only) | WorkOS | the app sends its own (it created the invitation) |
| Radar challenge | WorkOS always sends it | WorkOS always sends it |

- `app` mode never needs webhooks: every code or token comes back in a synchronous response.
- **The setting must match the dashboard** (Emails → Configuration). It's per environment, so it also changes hosted AuthKit's emails. If they disagree, users get two emails or none. The crate can't read the dashboard setting, so the README states the pairing, and the C0 spike confirms what happens when a type is off.
- The events are dispatched with `dispatch` (awaited) so a mail failure shows up. The app's listener should `mail::to(..).queue(..)`.

---

## 8. Coexistence

### 8.1 Hosted AuthKit

Both modes can be on at once. The hosted `GET /login` (`provider=authkit`) and the custom endpoints share the callback, `SessionLogin`, the token set, the middleware and logout.

**Cargo feature `signin`** (off by default) adds `routes::signin`, `signin::*`, the callback's continuation branch, the events and the testing pieces. It needs `session-laravel` for now; sealed mode follows in v0.3.

Runtime switches (`WorkosConfig.signin`):

| Env | Default | Effect |
| --- | --- | --- |
| `WORKOS_SIGNIN_ROUTES` | `true` (with the feature) | `false` keeps the library API but registers no routes |
| `WORKOS_SIGNIN_PREFIX` | `WORKOS_PREFIX` | route prefix |
| `WORKOS_SIGNIN_PASSWORD` | `true` | `POST /login` |
| `WORKOS_SIGNIN_REGISTER` | `false` | `POST /register` (§5.2) |
| `WORKOS_SIGNIN_MAGIC_CODE` | `false` | magic-code routes (§5.3) |
| `WORKOS_SIGNIN_INVITATIONS` | `false` | accept `invitation_token`; `/register` with a token even when `REGISTER` is off |
| `WORKOS_SIGNIN_PROVIDERS` | `authkit` | allow-list for `GET /login?provider=` |
| `WORKOS_SIGNIN_SSO` | `false` | allow `GET /login?connection_id=` and `organization_id=` *without* `provider=authkit` (direct SSO); `organization_id` with AuthKit stays allowed as today |
| `WORKOS_EMAILS`, `WORKOS_LOCALE` | `workos`, none | §7 |
| `WORKOS_SIGNIN_*_PAGE` | §3.2 | step pages |

- **Login page:** with `signin`, the app marks its own page (`#[auth::page(login)]`), and the existing rule "the app's page wins" applies. `WORKOS_MARK_LOGIN_PAGE` keeps marking the hosted route only when the app marks none.
- **Turning the hosted route off.** An app that wants no hosted fallback at all sets `WORKOS_SIGNIN_PROVIDERS` without `authkit`. `GET /login` then serves only buttons.

### 8.2 `ModelStore` and `WorkosModel`

- There's no new store method. Every grant ends in `store.sync(profile)`, the same find → `find_existing`/`link` → `create_from_profile` path as the callback, with the same `UserConflict` rule.
- **One addition: `WorkosModel::create_from_profile` may refuse.** It returns `Err(laravel_workos::Refused::new("message"))`, which becomes:
  - on the sign-in routes, `invalid!(email => message)`, a field error;
  - on the callback, `403`.

  In both cases the crate **revokes the just-created WorkOS session** (**(Live)** `200`, and the user's session list is empty after) (`user_management().revoke_session`, SDK `user_management.rs:1823`), so no orphan WorkOS session is left.
  - Ludus needs this: an uninvited WorkOS user must not get a bare local login (the hole the ludus inventory found in `create_from_profile`).
  - `MemoryStore`, `DbStore` and `WorkosApiStore` never refuse.
  - **(C4) As built:** `laravel_workos::Refused` (in `store`, no feature needed) is a `#[status(403)]` error: `Err(Refused::new("…").into())` from `create_from_profile` or any `UserStore::sync`. `complete_sign_in` revokes the session (the access token's `sid`) when the store's error is a `Refused` **or `Error::UserConflict`**, both deliberate refusals that would otherwise orphan a WorkOS session; a failed revoke is logged and the refusal stands. The sign-in routes turn it into `SignInError::Refused(message)`, a field error on `email`.
- `find_existing` must still match only `profile.email_verified`. Every custom-UI grant returns WorkOS's verified flag, which is `true` after the verification step, so linking works the same.

### 8.3 `session-laravel` refresh and logout

The tokens from every grant are the same WorkOS session tokens (same `sid`, rotating refresh token, and the same claims: `org_id`, `role`, `permissions`). The middleware, the single-flight refresh, Q15's logout-on-failure and `POST /logout` are unchanged.

- **Optional `WORKOS_LOGOUT=redirect|revoke`** (default `redirect`, PHP). With `revoke`, logout calls `revoke_session(sid)` and redirects locally, so a custom-UI app never shows WorkOS's domain, not even as a bounce. The fake already serves `sessions/revoke`. **(C7)** Built without the `signin` feature (a hosted-only app can use it too). It redirects to `WORKOS_LOGOUT_REDIRECT` or `/`, and still dispatches `SignedOut`. **(Live)** The real call answers `200` and the session is gone from the user's list. If the revoke fails (WorkOS down), the local logout stands and the failure is logged at `warn`: the browser has lost its tokens either way, and failing the logout would only strand the user.

---

## 9. Testing kit additions (`testing` feature)

`FakeWorkos` grows from "code + refresh" to every grant, keeping the existing style (in-process transport, recorded requests).

- **Users with credentials and state:**
  - `profile(..).password("secret")` for the password grant;
  - `.unverified()` (exists) → the first password or magic grant returns `email_verification_required`;
  - `.totp()` → `mfa_challenge` (one factor); `.mfa_required()` → `mfa_enrollment`;
  - `.organizations([("org_a", "Acme"), …])` → `organization_selection_required` when there is more than one;
  - `.sso_required(["conn_1"])`, `.auth_methods(AuthMethods { password: false, google_oauth: true, .. })`.
- **Endpoints served:**
  - all authenticate grants in §1.2, plus `create_user` (strength check: `"weak"` fails, with `errors[]`);
  - `magic_auth`, `password_reset` create and confirm, `email_verification/{id}`, `users/{id}/email_verification/send`;
  - `users/{id}/auth_factors`, `auth/factors/{id}/challenge`, `invitations/by_token/{token}`, `sessions/revoke`.
- **Codes are deterministic.**
  - Every code the fake issues is `"123456"` unless set with `fake.next_code("…")`.
  - `fake.last_magic_code(email)`, `fake.last_password_reset(email) -> {token, url}` and `fake.last_verification_code(email)` read what the "email" held. **(C5)** `last_password_reset` returns `Option<PasswordResetLink { token, url }>` (the `url` is hosted AuthKit's, as WorkOS's default). The fake's reset tokens are `reset_fake_N` and work once (`404 password_reset_token_not_found` after); the password `"weak"` fails with `password_strength_error` and two `errors[]`; a confirmation verifies the email and revokes the user's refresh tokens.
  - The fake accepts `null` for unset optional fields (§1.2).
- **One-shot overrides:** `fake.next_authenticate(Reply::InvalidCredentials | RateLimited(secs) | PolicyDenied | RadarChallenge | PendingExpired | EmailCompletionRequired | ServerError)`, like today's `next_refresh(Outcome::…)`.
  - **(C3)** Built instead, and enough for the code steps: `fake.reply_once(method, path, status, json)`, which answers the next request to any path once (a `429`, an outage, `one_time_code_too_many_attempts`), and `fake.pending_verification(email) -> (pending_token, email_verification_id)`, which leaves the state `email_verification_required` leaves, for seeding with `PendingBuilder::email_verification`. A typed `next_authenticate(Reply::…)` can wrap `reply_once` if a later unit wants it.
- **(C7) Built:** `fake.organizations(workos_id, [("org_a", "Acme"), …])` (more than one → the code exchange answers `organization_selection_required`, and the selection grant signs in with that `org_id`); `fake.next_code_exchange(Continue::…)` and `fake.next_organization_selection(Continue::…)`, where `testing::Continue` is `VerifyEmail | TwoFactor | SsoRequired(ids) | AuthMethods(methods) | PendingExpired`, with the C0 bodies; `fake.next_revoke(Outcome::ServerError)`. They live on `FakeWorkos`, not on `Profile` (a store type), and in `src/testing/fake/orgs.rs` behind one hook in `authenticate`. `Continue::VerifyEmail` goes through C3's verification state, so `POST /email/verify` with `fake.last_verification_code(email)` finishes the sign-in. `.unverified()` stays out of the code exchange: `ModelStore`'s tests sign unverified users in through it.
- **(C6) Built:** `testing::Continue::TwoFactorEnrol` (`403 mfa_enrollment` with the `user`), for `next_password_grant`, `next_code_exchange` and `next_organization_selection`; the fake serves `POST /user_management/users/{id}/auth_factors` (a TOTP factor with a QR code and its challenge; `FakeWorkos::totp_factors(user)` lists them), `POST /auth/factors/{id}/challenge`, and the `mfa-totp` grant, which takes `123456` for a pending token from `Continue::TwoFactor` or `TwoFactorEnrol` and one of its user's challenges, allows 3 wrong codes, then signs in through the user's `organizations`. In `src/testing/fake/mfa.rs`, with the pending tokens of `orgs.rs`. The per-user `.totp()` / `.mfa_required()` weren't built: the continuations are queued, which covers the password grant, the code exchange and organization selection. **(C9)** And the email-verification grant: `FakeWorkos::next_email_verification(Continue::…)`, for the demo's password → verify → MFA chain.
- **Helpers:**
  - `sign_in_with_password(&app, email, password)` posts to the real route with the CSRF cookie and returns the response, like `sign_in`;
  - `pending(&app, Step::TwoFactor, &fake)` seeds a pending session for page tests;
  - `assert_pending(&response, Step::VerifyEmail)`.
  - **(C9)** `pending(..)` and `assert_pending` weren't built: `testing::PendingBuilder` (C1) seeds a pending session, and tests read the `PENDING_KEY` session value.
- **(C2) As built:**
  - A user with a password is `FakeWorkos::user_with_password(profile(..), "secret")`, not `profile(..).password(..)`: `Profile` is the store's type, and the fake keeps the passwords itself.
  - The password grant (in `testing/fake/signin.rs`, next to C3's grants) matches the email in any case, answers `400 invalid_credentials` for an unknown email, a user without a password or a wrong one (C0), and C3's `403 email_verification_required` for an `.unverified()` user, whose pending token C3's email-verification grant accepts (tested end to end: password → emailed code → signed in). A right password then follows C7's `FakeWorkos::organizations` as a code exchange does (one membership signs in to it; several answer `organization_selection_required`, whose token `POST /organization` accepts), and `FakeWorkos::next_password_grant(Continue::…)` queues C7's `sso_required` or auth-methods bodies for it. Those are the bodies C0 measured on the code exchange; the password grant's own are unmeasured.
  - One-shot answers use C3's `reply_once(Method::POST, "/user_management/authenticate", status, body)` (a continuation body, a `429`, a `500`). C2 had built `next_authenticate(Reply::…)` in parallel and dropped it at the rebase, so there is one mechanism. `reply_once` sends no `Retry-After`, so a WorkOS `429` in tests reads as "60 seconds".
  - `sign_in_with_password(&app, email, password)` (a `testing::PasswordLogin`) posts a same-origin form (`Sec-Fetch-Site`), with `.from(&response)` and `.header(..)` like `sign_in`.
  - The test client skips CSRF (as Laravel's does in tests), so CSRF on these routes is the `web` group's, not tested here.
- **(C4) Built** (`src/testing/fake/users.rs`): `POST /user_management/users` (C0's `email_not_available` body for a taken email, `invalid_request_parameters` for one without `@`, `password_strength_error` for `"weak"`), `GET /user_management/users?email=` (the fake now keeps each request's query), `PUT /user_management/users/{id}`, `GET /user_management/invitations/by_token/{token}`. `fake.invite(email)` and `fake.invite_to(email, org, role)` return a token and, as WorkOS does, create the unverified user at once. A password or magic grant with the token accepts it, adds the membership with its role (the minted token's `role` claim), and verifies the email unless `fake.stale_invitations()` (sent more than 10 minutes ago). `fake.invitation_accepted(token)` and `fake.password_of(workos_id)` read the result. The email-verification grant now signs in to the user's memberships like the password grant (`orgs::memberships`, the split C6 made too). WorkOS's answers to a grant with a bad invitation token are guessed (`404`, `invite_not_pending`): the crate checks first, so they aren't reached.
- **(C8) Built** (`src/testing/fake/radar.rs`): `testing::Continue::Radar` (`403 radar_email_challenge` with the pending token, `radar_challenge_id` and `user`; the code is `next_code`, else `123456`, read with `FakeWorkos::last_radar_code(email)`), the radar-email-challenge grant (3 wrong codes, then `one_time_code_too_many_attempts`; signs in through the user's `organizations`), `Continue::PolicyDenied` (`403 policy_denied` with a `radar_detection_id`), a `radar_auth_attempt_id` on the fake's `magic_auth`, and `PendingBuilder::radar_challenge(id)`. A block on another call is `reply_once`.
- **(Live) Aligned with staging:** a weak password is `400` (`password_strength_error` on `create_user`/`update_user`, `password_reset_error` on a reset confirm) with WorkOS's two `errors[]` entries; a reset confirm answers the pre-reset user; TOTP challenges lock per challenge and can be expired (`FakeWorkos::expire_totp_challenges`); the code errors carry WorkOS's messages. `tests/live_signin.rs` reruns the live checks.
- **Tests per unit** (§12) go through the routes for all three response kinds:
  - Inertia (`X-Inertia` → redirect + `errors`);
  - plain web (redirect + flashed `errors`);
  - JSON (`422` / `200 {next}`).

---

## 10. Ludus: what it could delete, keep and change

Ludus is a single tenant. There are no organizations: roles come from records (`teachers`, `students`, `guardians` point at `users.id`). Every account is created from an invite or the `teacher:create` command; there is no self sign-up. Everyone has an email, minors included. [LUDUS]

### 10.1 Deletable once ludus is WorkOS-only

| Piece | Path |
| --- | --- |
| Password login handler (the page stays, re-pointed) | `src/http/handlers/session.rs` `store` (POST `/login`); its throttle `actions/logins.rs` `PASSWORD_GUESSES`, `password_guesses_key` |
| Forgot/reset handlers | `src/http/handlers/password_reset_links.rs`, `password_resets.rs`; `actions/logins.rs` `RESET_REQUESTS*`, `count_reset_request` |
| Reset mail | `src/mail.rs` `PasswordResetRequested`, `resources/views/mail/password-reset-requested.html` (or keep it as the `app`-mode template, §7) |
| Local account creation and password confirm for invitees | `actions/logins.rs` `exists_for`, `existing_for_invited`, `create_for_invited`, `LOGIN_JUST_MADE`; the password sections of `sign_ups.rs` and `guardian_sign_ups.rs` |
| `email_verified_at` | written in 3 places, never read |
| `remember_token` usage | remember-me is unsupported with WorkOS sessions (§3.1) |
| Demo routes | `/workos/me`, `/workos/admin`, `WorkosAdminPolicy` |
| Tests of the above | `tests/session.rs`, `tests/password_resets.rs`, the password parts of `sign_ups.rs`, `guardian_sign_ups.rs` and `minor_guardians.rs`, plus `teacher_command.rs`, rewritten against `FakeWorkos` |

### 10.2 Must keep (domain: WorkOS can't hold it)

- **Records and roles:** the `Teacher`, `Student`, `Guardian` and `Guardianship` models and tables, the role middleware (`ensure_teacher/student/guardian/onboarded`), and `home::show`'s routing by record.
- **Invites:** the `invites` and `guardian_invites` tables and their lifecycle.
  - The teacher's list shows Invited and InviteExpired stages, with resend and cancel.
  - `claim()` handles the race between two accepts.
  - A guardian invite's expiry is capped at the student's 18th birthday.
- **Guardianship consent** (`confirmed_at`: "a mistyped e-mail must not show a minor to a stranger"), the minor rules, and CPF uniqueness and held CPFs.
- **Signed invite links** (`ValidateSignature`): they prove the invitee owns the address, which is what lets ludus create WorkOS users already verified (§10.3).
- **The guard and session plumbing:** `Authenticate`, `RedirectIfAuthenticated`, the `sessions` table, the cache table (rate limits).
- **Enrollment "onboarding"** (workflow, `onboarding_mails`, nudge job, mails): it's domain, and it mails `user.email`.
- **App-side throttles** on the remaining credential forms. WorkOS sees ludus's server IP, not the person's.

### 10.3 Must change

| Piece | Change |
| --- | --- |
| `Auth/Login.tsx` + `session::create` | keep `/login` (`#[auth::page(login)]`); the form posts to `/workos/login`; one page switches on `pending.step` (verify-email and two-factor only if enabled) |
| `ForgotPassword.tsx`, `ResetPassword.tsx`, `ResetLinkClosed.tsx` | post to `/workos/forgot-password` and `/workos/reset-password`; set the dashboard reset URL to ludus's page |
| Invite accept (`sign_ups.rs`, `guardian_sign_ups.rs`, `SignUp.tsx`, `GuardianSignUp.tsx`) | **Two steps.** (1) Not signed in: the "Seu acesso" form calls `signin::register(.., email_verified: true)` (new person) or `signin::password` (existing login) inside ludus's handler, with `.return_to(<this invite page>)`. (2) Signed in with the invite's email: the page claims the invite and shows the personal-data form (birth date, CPF, address), saved as today. A pending step (MFA, Radar) therefore never loses the invite or the form. The minor checks and `claim()` are unchanged |
| `User::create_from_profile` | refuse (`Refused`) unless the verified email has an open invite or a record; this closes the branch's "bare login → 403 at `/`" hole. `update_from_profile` should sync `email`, because domain mail goes to `user.email` |
| `users.password` | stays NOT NULL with a random value: the `Authenticatable` derive requires it (FW-7). It can't be dropped until FW-7 lands |
| `POST /logout` + "Sair" | use `/workos/logout` (or `WORKOS_LOGOUT=revoke`) so the WorkOS session ends too |
| `teacher:create` | asks email and name only; calls `create_user { email_verified: true }` and then `reset_password` (WorkOS or ludus mails the link), or imports the user with a hash |
| Existing users | a one-off `ludus:workos-import` command: `create_user { email, email_verified: true, password_hash, password_hash_type: "bcrypt" }` for each user, then writes `workos_id`. Users keep their passwords: **(C0)** WorkOS accepts Laravel Rust's `$2y$` bcrypt hashes (and `$2b$`, `$2a$`), and the plaintext signs in afterwards |
| Seeder, `UserFactory`, `src/config/production.rs`, `.env.example` | `WORKOS_*` required in production; tests use `FakeWorkos` users with `.password("password")` |
| Reset mail language | `WORKOS_LOCALE=pt-BR` with WorkOS's template, or `WORKOS_EMAILS=app` with ludus's existing Portuguese template (question Q22) |

### 10.4 Flows WorkOS can't replace

- **Invite → role assignment.** WorkOS invitations add an *organization membership with a role slug*. Ludus has no organizations, and its "role" is a domain record created at invite time, carrying the teacher's data (student email, guardianship). A WorkOS invitation could carry the email and expiry, but not the guardianship consent, the 18th-birthday cap or the teacher's list stages. Ludus would still need its tables, so using WorkOS invitations as well only adds a second source of truth (question Q23).
- **Minor and guardian rules.** These are domain logic and stay in ludus whatever the identity provider.
- **Sign-in without an external dependency.** Today a WorkOS outage costs ludus nothing. WorkOS-only means:
  - no one can sign in during an outage;
  - under Q15 (PHP behaviour), users already signed in are **logged out** at their next refresh, about every 5 minutes.

  See question Q21, answered B: `WORKOS_REFRESH_OUTAGE=keep` (built in C1) keeps signed-in users through a refresh outage.

### 10.5 What ludus would write (or keep) after the switch

- **One login page:** password plus (optional) verify-email and two-factor steps.
- **The forgot and reset pages**, re-pointed.
- **The invite pages:** their password section now calls the crate's library.
- **About 40 lines of `WorkosModel`** (refuse, link by invite, sync email).
- **The import command.**

Ludus's own auth code shrinks to its domain.

---

## 11. Decisions made here (with reasons)

| Decision | Reason |
| --- | --- |
| Headless POST routes + library API + props contract; the app owns pages (§2) | Fortify's split; it's the only shape that fits domain sign-up pages; the framework answers Inertia, web and JSON for free |
| Fortify paths and fields; Breeze throttle and messages; `Redirect::intended` | Laravel convention (standing rule, adapted: no PHP precedent) |
| No `remember` | A framework remember cookie restores a user without WorkOS tokens; WorkOS's session lifetime governs |
| Sign-up and magic code off by default | `create_user`/`magic_auth` are API-key calls; the docs don't say the dashboard's sign-up toggle stops them |
| `signin::register(email_verified: true)` is library-only | A route must never let a visitor claim an address unverified |
| Library callers set `return_to`; app form data is never carried through a pending step | A step finishing on the crate's route would otherwise skip the app's domain step (ludus's invite claim) |
| Forgot-password always answers "sent" | Matches Laravel Rust's broker (silent for unknown emails); **deviation** from Breeze, which reveals |
| Sign-up reveals "email taken" | Breeze's `unique`; WorkOS can't send "you already have an account", so hiding it would just lose users. Throttled |
| Pending state: one session key, 15-minute expiry **(C0)** checked on read, `pull` before login; no regenerate until the login | WorkOS states no token lifetime; the session has no per-value TTL; a mid-flow regenerate would break `fetch` clients' CSRF token, and the login regenerates anyway |
| Continuations parsed from `raw_body` into our own structs, before `crate::Error` | SDK models drop the token; keeps `crate::Error` stable |
| User-route WorkOS 4xx → field errors (§6); callback keeps 4xx → 500 | On these routes the visitor caused them |
| `GET /login` provider/connection allow-list | Otherwise crafted links pick any provider or connection in the environment |
| Callback handles continuations (only with `signin`) | Direct provider/connection exchanges can return them; hosted AuthKit never does |
| `email_completion_required`, Radar SMS: unsupported, fall back to hosted / refuse | No SDK method / not in the docs; SMS is billed per message and sign-up only |
| `WORKOS_EMAILS=app` via events, no webhooks | Every code and token comes back synchronously |
| `WorkosModel` may refuse; a refusal revokes the WorkOS session | Invite-only apps (ludus) need it; no orphan WorkOS session |
| Fold W6's password reset into this work | One reset design, not two |
| Organization *selection* at sign-in is in scope; *switching* isn't | A multi-org user can't sign in without selection (Q5 stays) |
| Optional `WORKOS_LOGOUT=revoke` | A custom UI shouldn't bounce through WorkOS's domain; PHP's redirect stays the default |

---

## 12. Plan

Milestone **"signin"**: target the v0.2 release next to webhooks. W6's reset moves here. Estimates are agent-hours, in the PLAN.md style. **Complete:** every unit is built and tested against `FakeWorkos`; the last column lists what only a live run against WorkOS can check.

| Unit | Scope | Depends | Acceptance (tests) | Effort | Left for a live run |
| --- | --- | --- | --- | --- | --- |
| **C0 sandbox spike** ✅ | Against a real WorkOS staging environment (needs an API key from the user). Measure: the HTTP statuses of the continuation bodies; the pending-token and verification-code lifetimes; whether `create_user` and unknown-email `magic_auth` respect the "Sign up" toggle; whether the enrolment challenge works with the TOTP grant; whether `invitation_token` survives a continuation; whether a Laravel Rust bcrypt hash imports; what turning an email type off does; `pt-BR` emails. Results in `docs/research/spike-signin.md` | — | Every "not stated" in §1.1 answered or marked unknowable | 2.5 h | The spike's "needs dashboard" rows. **(Live)** The "Sign up" toggle turned off still needs the dashboard |
| **C1 core** ✅ | `signin` feature; `Continuation` parsing from `raw_body`; `PendingState` + expiry + `PendingSignIn` extractor + `signin::props`; `complete_sign_in` extracted from the callback; `SignInError` + §6 mapping; config section and boot validation | C0 (statuses) | Callback behaviour unchanged (existing tests green); props snapshot test (`tests/signin_core.rs`) | 4 h | — |
| **C2 password** ✅ | `POST /login`, Breeze throttle, `DELETE /pending`, `Redirect::intended`; fake password grant + `sign_in_with_password` | C1 | Inertia, web and JSON tests; throttle after 5; same message for an unknown email (`tests/signin_password.rs`) | 2.5 h | — |
| **C3 verify + magic** ✅ | Email verification step + resend; magic-code send and verify; `WORKOS_EMAILS=app` events for both | C1 | Unverified user → code → signed in; resend throttle; magic for an unknown email answers "sent" (`tests/signin_codes.rs`) | 3 h | ~~Magic codes~~ **(Live)** measured: they create the user at send and verify the email. The verification event stays unbuilt: the API can't return a resend's code (§7) |
| **C4 sign-up + invitations** ✅ | `POST /register`, `signin::register` library fn, strength errors, `invitation_token` accept + `InvitationAccepted`, `WorkosModel` `Refused` + session revoke | C2, C3 | Off by default (404); taken email; weak password `errors[]`; invite token → membership role in `Member` (`tests/signin_register.rs`) | 3 h | ~~The invitation flow~~ **(Live)** measured (§5.8). The "Sign up" toggle turned off against `create_user` still needs the dashboard |
| **C5 password reset** ✅ | `/forgot-password`, `/reset-password`, `PasswordResetLinkCreated`, the README dashboard steps; W6's reset stub removed | C1 | Always "sent"; bad token → `passwords.token`; sessions revoked → the next request that refreshes logs out (`tests/signin_reset.rs`) | 2 h | **(Live)** The reset API measured (§5.7); the email itself needs an inbox |
| **C6 TOTP** ✅ | Challenge (lazy `challenge_factor`) and enrolment (lazy factor, QR in props) | C2 | Challenge and enrolment round trips; reload creates no second challenge (`tests/signin_two_factor.rs`) | 2.5 h | ~~The enrolment's challenge; the wrong-code error~~ **(Live)** measured, with the lock and the 10-minute challenge (§5.6) |
| **C7 orgs, SSO, OAuth** ✅ | Organization selection; `sso_required` redirect; auth-methods error; `GET /login` allow-list; callback continuations; `WORKOS_LOGOUT=revoke` | C1 | Google button → callback → verify-email step; crafted `connection_id` → 404 (`tests/signin_orgs_sso.rs`) | 3 h | `organization_authentication_methods_required` (needs an organization policy); an SSO round trip (needs a browser). **(Live)** `sso_required` and organization selection measured |
| **C8 Radar** ✅ | `signals_id` passthrough, `radar_auth_attempt_id` threading, email challenge step, `policy_denied` | C2, C4 | Fake Radar challenge round trip; blocked → generic error (`tests/signin_radar.rs`); C4's invitation through the TOTP step (`tests/signin_two_factor.rs`) | 1.5 h | All of Radar (a preview, §5.9). **(Live)** Not active on staging: needs WorkOS support |
| **C9 docs + demo** ✅ | README section "Your own sign-in screens" (routes, library calls, props per step, settings, answers, coexistence, testing kit), the dashboard checklist (redirect, reset and invitation URLs, email types, sign-up toggle, Magic Auth, MFA, Radar via support), a demo page (plain HTML from one handler that switches on `step`, as the demo has no view engine), a CHANGELOG entry; `InvitationAccepted` on the AuthKit path | C2–C8 | Demo test runs password → verify → MFA against the fake (`examples/demo`); `tests/signin_authkit_invitations.rs` | 2.5 h | `InvitationAccepted` through hosted AuthKit (whether AuthKit accepts an invitation for another email) |

**Totals.**
- About 27 h.
- Critical path: C0 → C1 → C2 → C4 → C9, about 15 h.
- C3, C5, C6, C7 and C8 run in parallel after C1 or C2.

**Ludus migration** (in ludus, after C1–C5 and C9; about 12 h):

| Step | Work | Effort |
| --- | --- | --- |
| L1 | Import command + `workos_id` backfill | 2 h |
| L2 | Login page on the crate's routes + `WorkosModel` refuse and link-by-invite | 3 h |
| L3 | Forgot and reset pages re-pointed | 1 h |
| L4 | Invite pages call `signin::register`/`password` | 3 h |
| L5 | `teacher:create`, seeder, factory, production config, tests on `FakeWorkos` | 2 h |
| L6 | Delete §10.1 | 1 h |

---

## 13. Risks

| Risk | Plan |
| --- | --- |
| **Continuation statuses and lifetimes aren't documented** | C0 spike first. The parser keys on `code` and `error`, never on the HTTP status |
| **`create_user` and magic auth may bypass the dashboard's sign-up toggle** | Both off by default; the spike checks; the README warns |
| **The email setting is environment-wide** (`WORKOS_EMAILS` must match the dashboard; it also changes hosted emails) | README pairing table; the spike confirms what "off" does |
| **The dashboard's reset and invitation URLs default to AuthKit's pages** | The README's dashboard checklist (C9) |
| **A WorkOS outage = no sign-ins, and (Q15) logouts** | Q21 answered B. **(C1)** `WORKOS_REFRESH_OUTAGE=keep`: a refresh that fails with a `5xx`, a `429`, a timeout or a connection failure keeps the session and answers `503`; `invalid_grant` still logs out; default `logout` (PHP). A finished outage isn't reused by the single-flight refresher, so the next request retries instead of getting `503` for the 30-second reuse window. New sign-ins still need WorkOS |
| **A TOTP factor is left behind by an abandoned enrolment** | Documented. **(Live)** WorkOS doesn't list or offer an unverified factor; the next sign-in enrols again |
| **Radar for the API is a preview** | Radar steps tested only against the fake until access is granted |
| **The SDK sends `null` for unset optionals; a doc inconsistency on `authenticationChallengeId`** | The spike sends real requests through the SDK; the fake accepts both |
| **Enumeration at sign-up** | Throttle; documented (§11) |
| **Hidden framework APIs** | None new. Page marks are read through the existing `AuthConfig` `Debug` path (FW-12) |
| **Minors' accounts at a third-party identity provider (ludus)** | Question Q24. It's the user's legal call, not a technical one |

---

## 14. Open questions for the user

Only the ones that change what gets built; numbered after DECISIONS.md's Q3–Q20 (the plan units are C0–C9). Everything else is decided in §11.

**Q21. WorkOS outage policy (WorkOS-only apps).** Today a WorkOS outage costs ludus nothing. WorkOS-only means nobody can sign in during one. Under Q15 (answered "like PHP"), signed-in users are also logged out at their next refresh, every ~5 minutes.
- **A.** Keep Q15 as is. An outage logs everyone out, which is PHP parity.
- **B (recommended).** Add an opt-in `WORKOS_REFRESH_OUTAGE=keep`: on a WorkOS 5xx or timeout during refresh (not on `invalid_grant`), keep the session and answer `503` for that request. A revoked session still logs out. The default stays PHP. Ludus turns it on.
- **C.** Keep a local password fallback in ludus. That means keeping most of the code the user wants to delete.

**Q22. Who sends ludus's account emails** (reset, verification code, magic code).
- **A (recommended).** WorkOS sends them in `pt-BR` (`WORKOS_LOCALE=pt-BR`), with a custom email domain. It's the least code. The templates are WorkOS's, not ludus's. Ludus keeps sending its own invite emails (domain).
- **B.** Ludus sends them (`WORKOS_EMAILS=app`), reusing its Portuguese layout and templates. The matching email types are switched off in the WorkOS dashboard, for the whole environment.

**Q23. Ludus invites vs WorkOS invitations.**
- **A (recommended).** Keep ludus's invites (tables, signed links, mails). At accept, call `signin::register(email_verified: true)`. WorkOS invitations aren't used. Reason: guardianship consent, the 18th-birthday cap, and the teacher's Invited and InviteExpired stages need ludus's tables either way, and WorkOS invitations are about organization membership, which ludus doesn't have.
- **B.** Replace ludus's invite emails and tokens with WorkOS invitations (`send_invitation`, the dashboard's invitation URL → ludus's page), and keep ludus's tables for state. That makes two sources of truth for one invite, and WorkOS sends the invite emails.

**Q24. Minors' accounts at WorkOS (LGPD).** Ludus's students include minors who sign up with their own email. WorkOS-only puts their identities (email, password hash, IPs for Radar) at a US third party.
- **A.** Accept it, and cover it in ludus's privacy terms and guardian consent.
- **B.** Keep minors on local password accounts, which keeps part of ludus's auth code.
- **C.** Ask a lawyer before the ludus migration (L1).

**Recommendation:** C. The crate units (C0–C9) don't depend on this answer. Only the ludus migration does.
