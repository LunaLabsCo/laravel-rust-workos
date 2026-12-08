# Live run: the custom sign-in against WorkOS staging

Date: 2026-12-08. The "left for a live run" items of [`docs/design/custom-signin.md`](../design/custom-signin.md) (C2–C8), after the [C0 spike](spike-signin.md).

**Method.** `tests/live_signin.rs` is an ignored integration test that runs only with `WORKOS_LIVE_API_KEY` and `WORKOS_LIVE_CLIENT_ID` set. It boots a Laravel Rust app with the crate's provider, `MemoryStore` and every sign-in switch on (`WORKOS_SIGNIN_REGISTER`, `_MAGIC_CODE`, `_INVITATIONS`, `WORKOS_LOCALE=pt-BR`, `WORKOS_LOGOUT=revoke`).
- It drives the crate's own routes with JSON requests: `POST /workos/login`, `/register`, `/magic-code`, `/email/verify`, `/two-factor-challenge`, `/organization` and the others.
- The `Workos` service runs over a recording transport that wraps `LaravelTransport`, so every call the crate made, and WorkOS's answer, was logged (secrets, codes and tokens scrubbed).
- WorkOS facts the routes can't show were measured with direct API calls. The routes stop at the crate's own third wrong code.

The staging environment had:
- Magic Auth on;
- MFA **required** (every sign-in ends in TOTP);
- the reset, invitation and callback URLs on `localhost:8000`;
- an SSO connection claiming `example.com`.

Test users were `live-<run>-*@example.net`, which receive no mail. Codes came from the API:
- magic codes from `create_magic_auth`;
- reset tokens from `password_reset`;
- verification codes from `GET /user_management/email_verification/{id}`;
- TOTP codes computed from the enrolment's secret, which the crate's props expose.

Each answer is **measured**, **needs dashboard** (a setting only the user can change; the steps are under [Dashboard steps](#dashboard-steps)), **needs WorkOS support**, or **unknowable** from the API.

Rerun:

```text
WORKOS_LIVE_API_KEY=… WORKOS_LIVE_CLIENT_ID=… WORKOS_LIVE_RUN=r2 \
  cargo test --features signin,testing --test live_signin -- --ignored --test-threads=1 --nocapture
```

`z99_sweep` runs last and deletes what the run created. `x01` and `x02` each wait 11 minutes.

The last run (`r3`, 2026-12-08, on the tree rebased onto C9) passed 20 of 21. Staging stopped requiring MFA during it: `h01` still enrolled at 18:23, but by 18:34 `x01` signed in after `verify-email` alone and `x02`'s password grant signed in at once, so `x02` failed at its first step (`two-factor-enrol`). The expired-challenge fix it covers was measured in `r2`, and the code hasn't changed since. With MFA optional, `b01`, `b02`, `b05` and `x02` need a user with a factor or MFA required again.

## Findings that changed code

1. **A reset's answer has the user as it was before the reset.** `POST /user_management/password_reset/confirm` answers `{user}` with `email_verified: false` for an unverified user, yet `GET /users/{id}` reads `true` at once, and the next password grant skips verification. `signin::reset_password` returned that stale user, so its `Profile` said "unverified" right after WorkOS verified the address.
   - The crate now returns `email_verified: true` on success: the emailed token proved the address.
   - The fake answers like WorkOS: the old user in the body, the stored user verified.
2. **A weak password on a reset is `400 password_reset_error`** ("Could not reset password."). `create_user` and `update_user` answer `400 password_strength_error`. The fake answered `422 password_strength_error` for all three.
   - The crate already mapped both codes, keyed on the code, so no route changed.
   - The fake now answers both with WorkOS's status, code and `errors[]` (`password_too_short` with `minimum_length: 10`, `password_too_weak` with `suggestions`).
3. **WorkOS's rule messages end in a space** ("The provided password is not strong enough. "). The crate now trims each message before it becomes a field error. The fake keeps the space so the trim is tested.
4. **Magic codes sign up at send time** (see C3). The docs of `WORKOS_SIGNIN_MAGIC_CODE` and `signin::send_magic_code` now say so.
5. **A TOTP challenge dies after 10 minutes; the pending sign-in lives 15.** A code posted to an enrolment (or a challenge) more than 10 minutes after its challenge was created answers `400 one_time_code_expired`. The crate kept that dead challenge in the pending sign-in, so every later code, right or wrong, failed the same way until the third ended the sign-in.
   - A visitor who opened the QR code and came back 11 minutes later could not finish.
   - `signin::two_factor` now answers `one_time_code_expired` with a new `challenge_factor` on the factor (measured: it works on a just-enrolled factor too) and sends the same code once more, then answers as usual.
   - The fake's challenges now expire (`FakeWorkos::expire_totp_challenges`), and its wrong-code lock counts per challenge, as WorkOS does.
6. **The fake's TOTP and code messages** are now WorkOS's ("Invalid one-time code", "One-time code for '…' has had too many failed attempts.", "… has expired.").
7. **`FakeWorkos`'s emailed codes now follow staging** (C3); no crate code changed:
   - `magic_auth` for an unknown email creates the user, unverified, and the magic grant answers `404 entity_not_found` for an email it has no user for.
   - The magic grant verifies an unverified user and signs in: no verify-email step.
   - A verification resend creates a new verification ID, its code the newest one, and lifts the wrong-code lock.
   - Wrong, locked and used codes fail with WorkOS's messages, on the verification, magic and Radar grants alike.

## C2: password sign-in

| Question | Answer | How |
| --- | --- | --- |
| Continuation body, no factor yet (MFA required) | `403 {code: "mfa_enrollment", message, pending_authentication_token, user}` (full user) | measured |
| Continuation body, with a factor | `403 {code: "mfa_challenge", message, pending_authentication_token, user, authentication_factors: [{id, type: "totp"}]}` | measured |
| Unverified user | `403 email_verification_required` (C0's body, no `user`); after the code, `403 mfa_enrollment` | measured |
| Two organizations + MFA | **MFA comes first.** The password grant answers `mfa_enrollment`; the TOTP grant then answers `403 organization_selection_required`; the selection grant signs in to the chosen organization (`Member::organization()` set, role `member`) | measured |
| `sso_required` on the password grant | `400 {error: "sso_required", error_description, email, connection_ids: [conn_…]}`, the same shape C0 saw. The route answers JSON `200 {next: "sso", redirect}` to `…/authorize?connection_id=…&login_hint=<email>&redirect_uri=…&code_challenge_method=S256`. No user is created | measured |
| IP and user agent | The crate sends `ip_address` (`Request::ip()`; `127.0.0.1` from the test client) and the browser's `user_agent` on every grant. WorkOS stores both on the session (`GET /users/{id}/sessions`: `ip_address`, `user_agent`, `auth_method: "password"`) | measured |
| `Retry-After` on the password grant's `429` | **Not reachable cheaply:** 40 wrong passwords for one email in 12 s all answered `400 invalid_credentials`, though the docs give 10 a minute. Staging doesn't enforce that limit on failed passwords, so the crate's own `workos:login:{email}\|{ip}` throttle (5 a minute) is what stops guessing. `magic_auth`'s `429` does carry `Retry-After: 600` (below) | measured (no 429) |
| Bad pending token on the organization grant | `400 invalid_pending_authentication_token` ("has expired or is invalid") | measured |

## C3: email verification and magic codes

| Question | Answer | How |
| --- | --- | --- |
| Verification-code lifetime | 900 s (C0 confirmed) | measured |
| Magic-code lifetime | **600 s** (`expires_at - created_at`), as the docs say | measured |
| Wrong code (magic, verification, TOTP) | `400 {code: "invalid_one_time_code", message: "Invalid one-time code"}` → the route's `422` on `code` | measured |
| Too many attempts | The 4th wrong code is `400 one_time_code_too_many_attempts`, and the right code then fails the same way (magic, verification and TOTP alike) | measured |
| Used magic code | `400 one_time_code_previously_used` | measured |
| Unknown email on the magic grant | `404 {code: "entity_not_found", message: "User not found: '<email>'."}` → read as a wrong code, as designed | measured |
| **Is the lock per code or per pending token?** | **Per code.** Verification: after the lock, a resend's code works with the **same** pending token (signed on to `mfa_enrollment`). Magic: a new `create_magic_auth` works after the lock. TOTP: a new challenge on the same pending token works after the lock (it locks per challenge: "One-time code for 'auth_challenge_…' has had too many failed attempts.") | measured |
| Unverified user's magic grant | Verifies the email and goes straight on (`mfa_enrollment`, `email_verified: true` on the user): no verify step | measured |
| Unknown email, `create_magic_auth` | `201`, **and the user already exists** (`user_id` in the response; `list_users` finds one). The code then signs up (`email_verified: true`, then MFA). Sign-up is evidently on in this environment; with it off, needs dashboard | measured / needs dashboard |
| **Does the old verification ID return the new code after a resend?** | **No.** The resend (`POST /users/{id}/email_verification/send`) answers only `{user}`. The old ID then returns the **old** code and expiry (only `updated_at` changes), and that code is now `invalid_one_time_code`. The new code lives under a new verification ID that WorkOS doesn't name (a fresh password grant shows a new ID and a different code) | measured |
| Does the old pending token accept the newest code? | Yes (C0's measurement holds) | measured |
| `WORKOS_LOCALE` | `create_magic_auth` and `password_reset` carry `locale: "pt-BR"` and WorkOS accepts both (`201`). The verification resend has no locale field. The email's language can only be seen in an inbox | measured (request) / unknowable (content) |
| `429` on `magic_auth` | The 4th code for one email within a minute: `429 {code: "too_many_requests", message: "Rate limit exceeded. …"}`, `Retry-After: 600` | measured |

What it means for the crate:
- **`EmailVerificationCodeCreated` stays unbuilt** (§7's deferral). An app that sends its own emails can mail the first code (the continuation's `email_verification_id` gives it), but no API call returns a resend's code. `WORKOS_EMAILS=app` keeps covering magic codes and resets only.
- The crate's "start again after 3 wrong codes" is stricter than WorkOS, which would accept a resend's code on the same pending token. It is safe as built; a later version could offer a resend instead.

## C4: sign-up and invitations

| Question | Answer | How |
| --- | --- | --- |
| Invitation → `POST /register` within 10 minutes | Signed in with the invitation's organization and role (`/whoami`: `organization: org_…`, `role: "member"`); no verify step; `InvitationAccepted` dispatched once; the invitation `accepted` with `accepted_user_id`. Calls: `by_token` → `list_users {email}` → `PUT /users/{id}` → password grant (`403 mfa_enrollment`) → TOTP → `200` | measured |
| … after 10 minutes (the verify path) | Registered 11 minutes after the invitation: `verify-email` first, then TOTP enrolment, then signed in with the organization and role | measured |
| Used invitation token | `find_invitation_by_token` answers `200` with `state: "accepted"` → the route's `422` "This invitation is invalid or has expired." on `email` | measured |
| Unknown invitation token | `404 {code: "entity_not_found", message: "Invite not found: '<token>'."}` → the same field error | measured |
| Weak password on `update_user` | `400 password_strength_error` with `errors[]` (above). The route answers `422` with both rules on `password` | measured |
| `list_users { email }` | **Exact match, case-insensitive:** the exact and upper-case address find the one user; a prefix or `example.net` alone find none | measured |
| `Refused` → revoke | The TOTP grant signs in (`200`), the store refuses, `POST /user_management/sessions/revoke` answers `200`, the user's session list is empty, and the route answers the store's message on `email` | measured |
| Plain sign-up (`POST /register`) | `create_user` `201` (unverified), then the password grant `403 email_verification_required` → verify → TOTP enrolment → signed in | measured |

## C5: password reset

| Question | Answer | How |
| --- | --- | --- |
| Reset token lifetime | 900 s (C0 confirmed); `locale: "pt-BR"` accepted | measured |
| `email_verified` in the reset response | **`false`** for an unverified user, though the user is verified at once (finding 1) | measured |
| Sign-in after a reset (user was unverified) | No verify step: straight to MFA | measured |
| Used token | `404 password_reset_token_not_found`. Its message echoes the token ("Could not locate user with provided token: '…'"), so nothing should log WorkOS's message for this call. The crate maps it to `InvalidResetToken` without logging | measured |
| Reset `429` body | **Not reached:** 20 `password_reset` calls for one email within a minute all answered `201`, though the docs give 3 a minute. The crate's own 1-a-minute throttle applies | measured (no 429) |

## C6: TOTP

| Question | Answer | How |
| --- | --- | --- |
| Is the enrolment's challenge usable for the TOTP grant? | **Yes.** The crate posts the code with the challenge `create_user_auth_factor` returned; `challenge_factor` is never needed on that step | measured |
| Wrong TOTP code | `400 invalid_one_time_code` → `422` on `code` | measured |
| Three wrong codes | The 4th is `400 one_time_code_too_many_attempts`, then the right code fails too. **Per challenge:** a new `challenge_factor` on the same pending token takes the right code (`200`) | measured |
| `mfa_*` statuses | Both `403`, bodies under C2 | measured |
| Challenge lifetime | `challenge_factor`'s challenge expires after **600 s** | measured |
| A challenge or enrolment answered after it expired | `400 {code: "one_time_code_expired", message: "One-time code for 'auth_challenge_…' has expired."}`. Before the fix: the route's `422` on `code` with the dead challenge kept. After: a new challenge, and the same code signs in (finding 5; rerun live) | measured |
| `challenge_factor` on an enrolled, unverified factor | `201`, and the TOTP grant accepts its challenge (`200`) | measured |
| Abandoned enrolment → next sign-in | **`mfa_enrollment` again, not `mfa_challenge`.** An enrolled but unverified factor isn't listed (`GET /users/{id}/auth_factors` is empty after the enrolment page) and isn't offered. After the second enrolment succeeds, one factor is listed. So an abandoned enrolment leaves nothing the user sees; the design's "known wart" (§13) is WorkOS's to keep | measured |
| `totp_issuer` / `totp_user` | The factor reads `{issuer: APP_NAME, user: <email>}` | measured |

## C7: organizations, SSO, logout

| Question | Answer | How |
| --- | --- | --- |
| `organization_authentication_methods_required` body | Needs an organization auth-method policy, which the API can't set | needs dashboard |
| `WORKOS_LOGOUT=revoke` | `POST /workos/logout` calls `POST /user_management/sessions/revoke` (`200`), redirects locally (`302`), and the user's session list is empty afterwards | measured |
| A real SSO round trip on `example.com` | The connection is WorkOS's **Test Identity Provider**: `…/authorize?connection_id=` redirects (`302`, SAML `SamlRequest` + `RelayState`) to a page on `dashboard.workos.com`, which needs a person signed in to the dashboard. Not runnable from a test; the crate's half (the `sso_required` redirect) is measured above | unknowable here (needs the user's browser) |

## C8: Radar

| Question | Answer | How |
| --- | --- | --- |
| `signals_id` on `create_user` and the grant | Accepted (`201`, then the normal `403`), and ignored: `create_user` returns no `radar_auth_attempt_id` | measured |
| `radar_email_challenge`, `policy_denied`, `ip_address_required` | Radar for the API isn't active in this environment | needs WorkOS support |

## Sign-up toggle

`create_user` (`201`) and an unknown-email `create_magic_auth` (`201`, creating the user) both work, so sign-up is allowed in this environment now. Whether turning the dashboard's "Sign up" setting off blocks either API call: **needs dashboard** (step 2 below). Until then the crate keeps `WORKOS_SIGNIN_REGISTER` and `WORKOS_SIGNIN_MAGIC_CODE` off by default.

## Dashboard steps

For the staging environment (WorkOS dashboard, staging selected):

1. **When done with the live runs: Authentication → Features → "Multi-factor auth" → Optional** (or off) → Save changes. Nothing else in this run needs MFA required.
2. **Sign-up toggle:** *Authentication* section, the "Sign up" setting ([invite-only-signup](https://workos.com/docs/authkit/invite-only-signup)). Turn it **off**, rerun `c03_magic_code_unknown_and_unverified` and `h01_plain_sign_up_and_radar_fields` (`WORKOS_LIVE_RUN=toggle`, then `z99_sweep`), then turn it back on. This decides whether the two switches can rely on the toggle.
3. **Auth-methods body:** give an organization an authentication-method policy that forbids passwords, add a member with a password, and sign in with it. Only if the `auth_methods` shape should be confirmed against WorkOS.
4. **SSO round trip (optional):** signed in to the WorkOS dashboard in the same browser, open the app's `/workos/login?connection_id=conn_…` with `WORKOS_SIGNIN_SSO=true`, and complete the Test Identity Provider's page.
5. **Radar:** ask WorkOS support to enable Radar for the API, only if C8 should be tested against WorkOS.
6. **A `pt-BR` email:** send one magic code or reset to an inbox the user owns and read it.

## Cleanup

Done the same day by `z99_sweep` with `WORKOS_LIVE_SWEEP_ALL=1`, over the four runs (`r1`, `r1b`, `r1c`, `r2`):
- 27 users deleted (`200`), including the users WorkOS created for the invitations and the unknown-email magic code;
- 4 organizations deleted (`202`; they leave the list within a minute).

A final listing found no `live-` user or organization. The environment's own user and organization were not touched.

One invitation is still listed: the one without an organization from `d02`, now `revoked`. WorkOS revoked it when its user was deleted. The API has no call to delete an invitation, and an accepted or revoked one can't be revoked again.
