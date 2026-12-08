# U0 spike results: the `Member<U>` type story

Date: 2026-12-07. Pins: `laravel-rust =0.2.0`, `laravel-rust-http =0.2.0`, `workos =3.7.0` (default-features = false), dev-only `jsonwebtoken =10.3.0` (`aws_lc_rs`, `use_pem`).

**Run it:**

```sh
cd spike
CARGO_TARGET_DIR=../probe/target-workos cargo test --offline
```

**Result:** 32 tests pass (23 in `tests/type_story.rs`, 9 in `tests/verify.rs`).
- Some tests deliberately assert a negative; those are marked "(negative)" below.
- Mutation check: I removed the middleware's preset skip and neutered `before`. Five tests failed, then passed again once restored, so the tests do bite.

Files:
- `src/lib.rs`: `Member<U>`, `Claims`, the extractors, the `WorkosSession` middleware, `verify()`, `LaravelTransport` and the policy.
- `tests/common/mod.rs`: the RSA key, a JWKS built at test time, a `Mint` token builder and the `StaticJwks` transport.

## Summary

| # | Point | Verdict |
|---|---|---|
| 1 | Session guard on `User`; our middleware inserts `RequestUser<Member<User>>` | **Yes** (one API caveat, see 3) |
| 2 | `request.authorize::<Member<User>,..>` with `#[policy]` (incl. `before`) on `&Member<User>` | **Yes** |
| 3 | `Auth<User>::logout` still works on that route | **Yes.** Plan-change finding (no decision needed): middleware can't call `Auth::of(parts)` as §1.5 step 4 says; a public-API round trip works and persists |
| 4 | `Option<Member<User>>` for guests on web and api routes | **Yes**, but the extractor must check the extension first (mapping `Auth::of`'s `Err` to a guest isn't safe) |
| 5 | `acting_as(&member)` presets skip the middleware, and the extractor sees them via `Auth::of` | **Partly no.** The skip and the extractor work, but plain `acting_as(&member)` is a **guest to `Authenticate`** (302 to login). Fix: 5 lines in the middleware, or an `acting_as_member` helper |
| 6 | Ephemeral-key re-seal + `authenticate()` verifies a minted token; an impersonated token passes | **Yes** |

## 1. Session guard on `User` + middleware inserts `RequestUser<Member<User>>`: YES

**Proven by:**
- `p1_middleware_inserts_member_on_session_guard_route`: a real login, then `/dashboard` behind `Authenticate`. The handler's `Member<User>` has the token's org, role and permissions, with `trace=verified`.
- `p1_auth_of_member_reads_the_preset_without_a_side_channel`: `Auth<Member<User>>` taken directly in the handler sees the member.
- `p1_guest_on_authenticate_route_redirects_to_login`.

**Pattern** (web-group middleware, appended after `StartSession`):

```rust
let Some(session) = request.extension::<Session>().cloned() else { return Ok(next.run(request).await) };
let Some(tokens) = session.get::<TokenSet>("workos") else { return Ok(next.run(request).await) };
let workos = laravel::resolve::<Workos>().await?;
let verified = verify(&workos.client, &tokens).await;           // point 6
// … on failure: see point 3 (Q15 logout)
let Some(user) = request.user::<User>().await? else { … };       // public API
RequestUser::insert(request.extensions_mut(), Member::new(user, claims)); // laravel_http::auth::RequestUser (L2)
Ok(next.run(request).await)
```

**Findings:**
- **The `CurrentMember<U>` side-channel extension in plan §1.4/§1.5 is redundant.**
  - `Auth::<Member<U>>::of` builds an `Auth` from the `RequestUser<Member<U>>` preset (`session: None`) even though `Member<U>` isn't the session guard's type (`http/src/auth/guard.rs:332-361`).
  - So `RequestUser::insert` alone feeds the `Member<U>` extractor, `Auth<Member<U>>`, `request.user::<Member<U>>()` and `request.authorize::<Member<U>,..>`. Drop `CurrentMember`.
- `RequestUser` and `unauthenticated` are **not** re-exported by `laravel::auth`. They come from `laravel_http::auth`, so they need the exact pin that is already in the plan (L2).
- `request.user::<User>()` and `request.extensions_mut()` are public. `request.parts()` is **not** (`pub(crate)`, `http/src/http/request.rs:299`), which matters for point 3.
- `Member<U>: Authenticatable` with `type Id = U::Id`, `auth_password` returning `None` and `remember_token` returning `None` is enough.

## 2. `request.authorize::<Member<User>,..>` + `#[policy]` on `&Member<User>`: YES

**Proven by:**
- `p2_policy_on_member_allows_in_org_with_permission` (200)
- `p2_policy_on_member_denies_other_org_with_403`
- `p2_policy_denies_without_permission_or_without_org` (403 both ways; `can_do` is false without an org, per Q6)
- `p2_generic_ability_fn_works_with_request_authorize`: `has_permission::<User>` (a plain generic fn) through `request.authorize::<Member<User>, _, _>`. 200 in an org, 403 without one.
- `p2_before_short_circuits_for_admin`: an admin with no permissions edits another org's project.
- `p5_policy_through_acting_as`

**Pattern** (exactly the plan's §1.3 shape: a concrete, non-generic policy with `before`):

```rust
#[policy]
impl ProjectPolicy {
    fn before(m: &Member<User>) -> Option<bool> { m.has_role("admin").then_some(true) }
    pub fn update(m: &Member<User>, p: &Project) -> bool { m.in_org(&p.org_id) && m.can_do("projects:update") }
}

pub async fn edit(request: Request) -> laravel::Result<String> {   // Request last
    let project = Project { org_id: "org_01".into() };
    request.authorize::<Member<User>, _, _>(ProjectPolicy::update, &project).await?;
    Ok("edited".into())
}
```

**Note:** `#[policy]` rejects generic impls ("a policy can't be generic"). So the plan's generic `abilities.rs` items (`has_permission` and the rest, "generic over `Member<U>`") must be **plain generic functions**, not a `#[policy]` impl. That works (tested):

```rust
pub fn has_permission<U>(m: &Member<U>, permission: &str) -> bool { m.can_do(permission) }
request.authorize::<Member<User>, _, _>(has_permission::<User>, "projects:update").await?;
```

## 3. `Auth<User>::logout` on that route: YES

**Proven by:**
- `p3_auth_user_logout_works_where_member_was_inserted`: a `POST /logout` handler takes `Auth<User>` and `Member<User>`. `logout()` works, `auth.user()` is `None` afterwards, and `assert_guest()` passes.
- `p3_q15_bad_token_logs_out_in_middleware_and_continues_as_guest`: an unknown `kid` gives `invalid_jwt`, the middleware logs out, and `/who` shows `user=- trace=logged-out`.
- `p3_q15_middleware_logout_persists_to_the_next_request`: the next request, sent with the cookies from the logout response, is still a guest with the tokens gone (`user=- trace=no-tokens`). The round-trip logout is saved.
- `p3_q15_expired_token_logs_out_too`: Q15. The spike has no refresh, so `session_expired` also logs out.
- `p3_q15_on_authenticate_route_group_middleware_runs_first`: a 302 to login, which proves **web-group middleware runs before route-level `Authenticate`**. U7 can rely on this ordering.

**Plan-change finding** (not a "no" on point 3; no user decision needed):
- Plan §1.5 step 4 says the middleware calls `Auth::of(parts).logout()` (L8).
- That doesn't compile, because `Request::parts()` is `pub(crate)` and `Auth::of` takes `&Parts`.

**Smallest alternative** (public API only, tested):

```rust
pub async fn logout_user(request: Request) -> laravel::Result<Request> {
    let (parts, body) = request.into_http().into_parts();      // public
    Auth::<User>::of(&parts).await?.logout().await?;            // #[doc(hidden)] pub, already used by the plan
    Ok(Request::from_http(http::Request::from_parts(parts, body)))
}
```

`into_http` and `from_http` carry already-loaded input across (`request.rs:274`, `:175`). Only per-request `OnceLock` caches (encrypter, id, current route) reset, which is harmless.

**Caveat:** the erased request user survives a same-request logout. After `logout()`, `request.authenticated()` is still `true` in that handler, because `ErasedRequestUser` stays in the extensions; the test pins this. It only affects code later in the same request (`Throttle` keys, `current_password`), so document it.

## 4. `Option<Member<User>>` for guests on web and api routes: YES (with a precise check)

**Proven by:**
- `p4_optional_member_is_none_for_guest_on_web_route` (200 "guest")
- `p4_optional_member_is_none_for_guest_on_api_route` (200 "guest")
- `p4_optional_member_is_some_when_logged_in`
- `p4_optional_member_on_api_route_with_preset`
- (negative) `p4_auth_of_member_without_preset_is_an_error_not_a_guest`: a bare `Auth<Member<User>>` with no member preset is a **500** (`no_session_guard`), not a guest.

**Pattern:** axum 0.8 `OptionalFromRequestParts` via `laravel::axum`, so `Option<Member<U>>` is a handler argument with no wrapper.

```rust
pub async fn current_member<U: Authenticatable>(parts: &Parts) -> laravel::Result<Option<Member<U>>> {
    if parts.extensions.get::<RequestUser<Member<U>>>().is_none() { return Ok(None); }   // precise guest check
    Auth::<Member<U>>::of(parts).await?.user().await
}
impl<U: Authenticatable, S: Send + Sync> FromRequestParts<S> for Member<U> {
    type Rejection = laravel::Error;
    async fn from_request_parts(p: &mut Parts, _: &S) -> laravel::Result<Self> {
        current_member(p).await?.ok_or_else(laravel_http::auth::unauthenticated)   // 302 login / 401 JSON
    }
}
impl<U: Authenticatable, S: Send + Sync> OptionalFromRequestParts<S> for Member<U> {
    type Rejection = laravel::Error;
    async fn from_request_parts(p: &mut Parts, _: &S) -> laravel::Result<Option<Self>> { current_member(p).await }
}
```

**Plan change:** §1.4 says the fallback's `Err` "maps to a guest". Replace that with the extension-presence check above, so real errors (services missing, provider failures) still surface.

## 5. `acting_as(&member)` presets: PARTLY NO

**What works:**
- `p5_preset_skips_middleware_even_with_session_tokens`: the session holds `user_02` with a `viewer` token, and the request presets `user_01` as admin. The handler sees the preset admin with `trace=preset`, so the middleware skipped verification.
- `p5_policy_through_acting_as` and `p4_optional_member_on_api_route_with_preset`: the extractor and policies see the preset through `Auth::of`.

**The "no":**
- (negative) `p5_plain_acting_as_member_is_a_guest_to_session_authenticate`: with no help, `app.get("/dashboard").acting_as(&member)` is a **302 to login**.
- `Authenticate` asks the session guard, i.e. `Auth<User>` (`guard.rs:51`), and only a `RequestUser<User>` presets that. So plan §1.4's "plain `acting_as` works through the fallback" holds only on routes **without** `Authenticate`.

**Smallest alternatives** (both tested; I'd ship both):

1. **Test helper** (`p5_acting_as_user_and_member_passes`): preset both types. `TestRequest::acting_as` is public, so `testing::ActingAsMember` is an extension trait:
   ```rust
   app.get("/dashboard").acting_as(m.user()).acting_as(&m)   // = .acting_as_member(&m)
   ```
   The second call wins the `ErasedRequestUser` slot. The id is the same either way.
2. **Middleware mirror** (`p5_plain_acting_as_member_passes_with_middleware_mirror`): plain `acting_as(&member)` works on web-group routes because our middleware runs before `Authenticate`.
   ```rust
   if request.extension::<RequestUser<Member<User>>>().is_some() {
       if request.extension::<RequestUser<User>>().is_none() {
           if let Some(member) = request.user::<Member<User>>().await? {
               RequestUser::insert(request.extensions_mut(), member.user().clone());
               RequestUser::insert(request.extensions_mut(), member); // keep the erased user = Member
           }
       }
       return Ok(next.run(request).await);
   }
   ```

**Plan sections this changes:**
- §1.4: the extractor comment. Plain `acting_as` only reaches routes without `Authenticate` unless the mirror is in.
- §1.5 step 6: "Already preset: do nothing" becomes "mirror to `RequestUser<S::User>`, then skip".
- §3.1: the "Acting helpers" row. Add `acting_as_member`, and say why plain `acting_as` needs the mirror.
- §1.2: `testing/acting.rs`.
- U2 and U7 acceptance.

## 6. Ephemeral-key re-seal + `authenticate()`: YES

**Proven by:** `tests/verify.rs`, running on plain tokio with no app, through the in-process `StaticJwks` transport.
- `p6_valid_token_verifies_and_claims_decode`: authenticated. `roles` and `feature_flags`, which `SessionState` lacks, are decoded from the verified payload.
- `p6_jwks_fetched_once_across_many_verifications`: 100 verifications cause **1** JWKS fetch. The `Client`'s own `session_jwks` `OnceLock` caches, so no separate `JwksHelper` is needed.
- `p6_expired_token_needs_refresh`: `needs_refresh`, reason `session_expired`.
- `p6_rejects_wrong_kid_agent_tokens_and_garbage`: wrong `kid`, `sub_type` agent, missing `sid`, missing `auth_time`, `sub_profile` widget and a garbage token each give `invalid_jwt`.
- Impersonated tokens:
  - `p6_impersonated_token_passes_when_store_has_no_impersonator`: passes, and `state.impersonator` comes from the **token**.
  - `p6_impersonated_token_passes_with_matching_stored_impersonator`: passes.
  - `p6_mismatched_stored_impersonator_is_rejected`: a different email, a different reason, a missing reason, or a stored impersonator with a plain token each give `invalid_jwt`.
- `p6_laravel_transport_outside_context_is_an_error_not_a_panic`: the context guard returns `Err`, and the SDK reports `invalid_jwt`.
- `p6_end_to_end_with_laravel_client_fake`: **points 1 and 6 compose inside the app**. The middleware verifies through `LaravelTransport`, and a `client::fake()` set up in the **test** context serves the JWKS to the request.

**Pattern:**

```rust
fn ephemeral_key() -> &'static str {            // per-process random 64-hex, never leaves the process
    static KEY: OnceLock<String> = OnceLock::new();
    KEY.get_or_init(|| { let mut b = [0u8; 32]; getrandom::fill(&mut b).unwrap(); hex::encode(b) })
}
pub async fn verify(client: &workos::Client, tokens: &TokenSet) -> Verified {
    let data = SessionData {
        access_token: tokens.access_token.clone().into(),
        refresh_token: tokens.refresh_token.clone().into(),
        user: None,
        impersonator: tokens.impersonator.clone().map(|i| AuthenticateResponseImpersonator { email: i.email, reason: i.reason }),
    };
    let Ok(sealed) = seal_session(&data, ephemeral_key()) else {
        return Verified { state: SessionState { reason: "seal_failed".into(), ..Default::default() }, claims: None };
    };
    let state = SessionManager::new(Some(client), sealed, ephemeral_key()).authenticate().await;
    let claims = state.authenticated.then(|| Claims::from_verified_token(&tokens.access_token)).flatten();
    Verified { state, claims }
}
```

**Notes for U3 and U7:**
- **A JWKS outage and a bad signature both report `invalid_jwt`.** The SDK maps every verify error to that string (`wos/src/helpers/session.rs:150`). Under Q15 (log out on any failure, as PHP does) that's what the user chose, but it means **a WorkOS/JWKS outage logs everyone out**. U7 can't tell the two apart without its own JWKS pre-check.
- `jsonwebtoken::jwk::Jwk::from_encoding_key` builds the JWKS from the PEM at test time. So `testing::keys` needs only the PEM, not a precomputed JWKS fixture (§3.1).
- `use_pem` must be enabled on the dev/testing `jsonwebtoken`; workos turns default features off. Feature unification with workos' copy is fine.

## Plan sections to update (summary)

- **§1.4 `member.rs`:**
  - Drop `CurrentMember<U>`; `RequestUser::insert` is enough.
  - The extractor checks `RequestUser<Member<U>>` presence, then `Auth::of`. Don't map `Err` to a guest.
  - Plain `acting_as` works only with the mirror (point 5).
- **§1.4 `abilities.rs`:** plain generic fns, not a `#[policy]`, because policies can't be generic.
- **§1.5 session-laravel:**
  - Step 4: logout from middleware uses the `into_http`/`from_http` round trip, not `Auth::of(parts)`. The 503 branch is already gone per Q15.
  - Step 5: no `CurrentMember`.
  - Step 6: mirror a preset member to `RequestUser<S::User>`, then skip.
- **§3.1:** add the `acting_as_member` helper. The JWKS comes from the PEM at test time.
- **§5 FW-2:** add a public `Request::parts()` or `Request::auth::<U>()` so middleware can reach `Auth` without the round trip.
- **§6 risks:**
  - Add "a JWKS outage reads as `invalid_jwt`, so under Q15 it logs everyone out".
  - Add "the erased request user survives a same-request logout".
