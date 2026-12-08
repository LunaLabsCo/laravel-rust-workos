# Spike C0: custom sign-in against a real WorkOS staging environment

Date: 2026-12-08. Unit C0 of [`docs/design/custom-signin.md`](../design/custom-signin.md) §12.

**Method.** A throwaway Python harness, outside the repo, sent raw HTTP to `api.workos.com` with the user's **staging** API key and client ID (never printed or stored here). Authenticate bodies carried every optional field the way the `workos` 3.7.0 SDK sends them, unset ones as JSON `null`. Test users were `c0-spike-*@example.net`; two organizations and one invitation were created too. Every one was deleted at the end (see [Cleanup](#cleanup)). Codes and tokens came from the API's own responses (`GET /user_management/email_verification/{id}` returns the code; the reset call returns the token), so no inbox was needed.

Each answer says **measured**, **needs dashboard** (a setting the thread can't change; the exact steps are in [Dashboard steps](#dashboard-steps)), or **unknowable** from the API.

## Answers to §1.1's "not stated" and §12's list

| Question | Answer | How |
| --- | --- | --- |
| HTTP status of the continuation bodies | **403** for `email_verification_required` and `organization_selection_required`. `sso_required` is **400**, OAuth-shaped (`error`, `error_description`, `email`, `connection_ids`). `mfa_*`, `radar_*` and `organization_authentication_methods_required`: needs dashboard (likely 403 like their siblings, not measured) | measured |
| Pending-token lifetime | Outlives its 15-minute code; a resend revives it (17 min measured). See [Pending-token lifetime](#pending-token-lifetime) | measured |
| A used pending token | `400 invalid_pending_authentication_token` ("has expired or is invalid"), after success too: single use | measured |
| Verification-code lifetime | **15 minutes** (`expires_at - created_at` = 900 s) | measured |
| Reset-token lifetime | **15 minutes** | measured |
| Magic-code lifetime | Docs say 10 minutes; Magic Auth is **off** in this environment (`400 authentication_method_not_allowed`), so not measured | needs dashboard |
| Wrong codes allowed | **3.** The 4th wrong code answers `one_time_code_too_many_attempts`, and then the right code fails the same way: the pending sign-in is dead | measured |
| `create_user` vs the "Sign up" toggle | `create_user` with the API key works (201) in this environment. Whether the toggle is on here, and what it does when off, needs dashboard | needs dashboard |
| Unknown-email magic code vs the toggle | Magic Auth is off; `magic_auth` for an unknown email creates no user while off | needs dashboard |
| Enrolment challenge with the TOTP grant | Enrolment (`POST /user_management/users/{id}/auth_factors`) returns `{authentication_factor, authentication_challenge}`, the challenge with an `expires_at`. But an enrolled factor alone does **not** make the password grant return `mfa_challenge` (it signs in, 200): MFA is off in this environment. So the grant with that challenge couldn't be tried | needs dashboard |
| `invitation_token` through a continuation | **Survives, and needn't be resent.** Password grant with the token → `organization_selection_required` → selection grant *without* the token → 200; the invitation is `accepted`, its membership `active`, the email verified | measured |
| Laravel Rust's bcrypt hash imports | **Yes.** `create_user { password_hash, password_hash_type: "bcrypt", email_verified: true }` with `$2y$` (Laravel Rust's format), `$2b$` and `$2a$` all return 201, and the plaintext then signs in (200) | measured |
| What turning an email type off does | needs dashboard | needs dashboard |
| `pt-BR` emails | `password_reset` with `locale: "pt-BR"` is accepted (201). The email's language and content can only be seen in an inbox, which `example.net` isn't | unknowable here (needs a real inbox) |
| SDK sends `null` for unset optionals | Accepted on the password, email-verification and organization-selection grants | measured |

## Findings that change the design

1. **Sending an invitation creates the WorkOS user at once** (unverified, no password). `create_user` for that email then fails with `email_not_available`. So §5.2's "invitation sign-up: `create_user`, then the password grant with `invitation_token`" can't work. What does work (measured):
   1. `find_invitation_by_token` (state `pending`, email matches);
   2. find the invited user by email (`list_users { email }`) and `update_user { password, first_name, last_name }`;
   3. the password grant with `invitation_token`: email verification is skipped (we were inside the 10-minute window the docs give; outside it, expect `email_verification_required`), and the invitation is accepted even if a continuation follows.

   Setting a password on an existing user is only safe because the invitation token proves the address. The crate must never do step 2 without step 1. (C4 changes; the design's §5.2 and §5.8 now say so.)
2. **WorkOS locks a pending sign-in after 3 wrong codes**, not the 5 the design's own counter allowed. The crate forgets the state on `one_time_code_too_many_attempts`, and its limit (`MAX_FAILURES`, enforced by the code routes in C3/C6) is 3 to match (§4.2).
3. **Codes the design didn't list** (now in §6 and in `SignInError`):
   - `authentication_method_not_allowed` (`error`, 400): the method is off (Magic Auth here) → "This sign-in method isn't available.";
   - `too_many_requests` (429, `Retry-After: 600` on `magic_auth`) → the throttle message;
   - `password_reset_token_not_found` (404) for a bad **or already used** reset token → `passwords.token`;
   - `invalid_organization_id` (400) → field `organization_id`;
   - `invalid_request_parameters` (422) with `errors: [{code: "email_required"}]` for a malformed email on `create_user` → `validation.email`;
   - `user_creation_error` with `errors: [{code: "email_not_available"}]` (no `field`) for a taken email.
4. **`email_verification_required` carries no `user`**, only `email` and `email_verification_id`. The resend (`send_verification_email(user_id)`) gets the user ID from `GET /user_management/email_verification/{id}` (`user_id`). `organization_selection_required` does carry the full `user`.
5. **An unknown email answers exactly like a wrong password** (`400 invalid_credentials`, "Invalid credentials for '…'"), so password sign-in is enumeration-safe as designed. A reset for an unknown email is **`404 entity_not_found`**: the route must swallow it and answer "sent" (§5.7 already says so).
6. **A reset revokes the user's sessions** (measured): the old refresh token then gets `400 invalid_grant` "Session has already ended." The crate's `is_invalid_grant` already accepts 400 and 401.
7. **The default password-reset URL** in the reset response points at the environment's hosted AuthKit domain (`*.authkit.app`), confirming §5.7's dashboard step.
8. **This staging environment has an SSO connection that claims `example.com`.** Every `example.com` sign-in, even for an unknown email, answered `sso_required`. Tests against this environment need another domain (the spike used `example.net`).
9. **The pending sign-in lasts as long as its code, 15 minutes, and a resend restarts it** (see below). `PENDING_TTL` is now 15 minutes, not 10.

## Pending-token lifetime

Five unverified users each got an `email_verification_required` pending token at the same moment. At each age, the probe sent a wrong code, then the right one:

| Age | Wrong code | Right code |
| --- | --- | --- |
| 5 min | `invalid_one_time_code` | 200, signed in |
| 11 min | `invalid_one_time_code` | 200, signed in |
| 16 min | `one_time_code_expired` | `one_time_code_expired` |
| 17 min, after a resend | | **200, signed in** with the old pending token and the new code |

So the pending token outlives its code. What ends a sign-in is the code's 15 minutes, and a resend restarts them on the same token. (A dead token would answer `invalid_pending_authentication_token`; none did.) The token's absolute lifetime past 17 minutes wasn't measured: the 31- and 61-minute probes were stopped, since the crate doesn't depend on it. If WorkOS ends the token first, the step answers `invalid_pending_authentication_token`, which the crate maps to "start again" (`PendingExpired`).

**What changed:** `PENDING_TTL` went from 10 to 15 minutes, matching the code; at 10 the crate would end sign-ins WorkOS still accepts. A resend sets `created_at = now` (§5.4). A magic code (10 minutes, per the docs) just fails at WorkOS once stale.

## Not measured (needs the dashboard or a preview)

- `mfa_enrollment`, `mfa_challenge`, the enrolment challenge on the TOTP grant: MFA is off.
- Magic codes (lifetime, unknown-email sign-up with the toggle on and off): Magic Auth is off.
- The "Sign up" toggle's effect on `create_user` and `magic_auth`.
- Email types switched off; `pt-BR` email content.
- `organization_authentication_methods_required`: needs an organization auth-method policy.
- Radar (`radar_email_challenge`, `policy_denied`, `ip_address_required`): API Radar is a preview that support enables.

## Dashboard steps

For the staging environment the key belongs to (WorkOS dashboard, staging selected). Paths are quoted from WorkOS's docs where they give one; where the docs name only a section, that is said, and the label on screen may differ. The re-run commands are for the thread that does C3/C6/C4.

1. **Magic Auth: on.** The docs say only "enabled in the *Authentication* section" ([magic-auth](https://workos.com/docs/authkit/magic-auth)). Needed for C3's magic code, and to measure the code's lifetime and whether an unknown email signs up.
2. **"Sign up" setting**, in the *Authentication* section ([invite-only-signup](https://workos.com/docs/authkit/invite-only-signup); no finer path given). Note whether it's on now, turn it **off** for a re-run of `create_user` and unknown-email `magic_auth`, then put it back. This decides whether `WORKOS_SIGNIN_REGISTER` / `WORKOS_SIGNIN_MAGIC_CODE` can rely on the toggle (§5.2, §5.3).
3. **Authentication → Features → "Multi-factor auth" card → Enable → Required → Save changes** ([mfa](https://workos.com/docs/authkit/mfa); dashboard.workos.com/environment/authentication/features). Temporarily, or on a second staging environment. Needed for C6's `mfa_enrollment` / `mfa_challenge` round trips and the enrolment-challenge question. Set it back afterwards, or every staging sign-in asks for TOTP.
4. **Emails → Configuration → Manage** (Admin role; [custom-emails](https://workos.com/docs/authkit/custom-emails)): turn off one type (say password reset) for a re-run that shows what the API returns when WorkOS doesn't send, then turn it back on. The per-type labels appear only in the docs' screenshots. Email verification can't be turned off ("Email verification is always on"). Only matters if an app uses `WORKOS_EMAILS=app`; ludus doesn't (Q22 → A).
5. **A `pt-BR` email:** send one reset to an inbox the user owns and look at it (not something the thread can do). The docs fetched say nothing about a custom sending domain; if ludus wants one, it's a question for WorkOS.
6. **Applications → your application → Redirects** ([custom-emails](https://workos.com/docs/authkit/custom-emails)): set the **password reset URL** and the **user invitation URL** to the app's pages (ludus: its reset page and its invite page), and make sure the app's callback is a redirect URI. Needed before C5 and C4 are tried end to end.
7. **The `example.com` SSO connection:** fine to keep, but tests and demos must not use `example.com` addresses against this environment. If it was a leftover, delete it from the organization that owns the domain.
8. **Radar for the API:** ask WorkOS support to enable the preview, only if C8 should be tested against WorkOS rather than the fake.

## Cleanup

Done the same day. The sweep listed every user (all pages) and deleted each `c0-spike-*` one: 16 users, including the one the invitation created and the one on `example.com`. Each answered 200. The two spike organizations were deleted (202, then 404 on read). The invitation was already accepted, so revoking it answered `invite_not_pending`, as expected; it no longer appears in the invitation list, since its user and organization are gone. A final full listing found no `c0-spike-*` user. The environment's one other user was not touched.
