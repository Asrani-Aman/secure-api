# secure-api plan

This file holds only what is needed to pick the work up again: the goal, the
important decisions, the progress, and the next steps. It is not a log of
questions and answers. When a discussion ends, record the decision and one
line of reason, nothing more.

The longer version of this file, with probe results and line-by-line
Hyperswitch evidence, is in git history (`git show 9f8646c:docs/PLAN.md`).

## How to resume

1. Read this file.
2. Find the row marked "Next" in "Next steps".
3. Run the checks listed under "Checks" to confirm the tree is healthy.
4. Run `git status` to see what the owner has not committed yet.

Rust is in `~/.cargo/bin`. The checks use two toolchains: current stable
(1.100.0) and 1.88.0, the minimum version the crate declares. 1.84.0,
1.85.0 and 1.93.0 are also installed.

## Goal

A reusable Rust framework for API authentication and authorization. The core
does not depend on any web framework or on any one application. A new
authentication method must be easy to add: new code, no change to existing
code.

What an adopting service gets:

- A service only declares the policy of each route. The library does the
  rest.
- Every route is authenticated by default. A route is public only when it
  says so. A route with neither declaration does not compile.
- An authorized route declares who can call it, what proof it requires, what
  action it permits, and which resources the caller can access.
- A request that fails a required check stops before the protected operation
  runs.

Each guarantee sits at the earliest stage that can see a violation:

| Stage | Guarantee |
|---|---|
| Compile time | A route cannot exist without a policy. A verified caller cannot be made outside the verification code. A route cannot be checked with the wrong kind of caller. |
| Start-up | The adapter validates the declared routes and profiles before serving (planned). |
| Request time | The library verifies the credential, then checks the action, then checks the resource scope. The application supplies only the lookups and the rules. |
| Pipeline and release | A route listing shows every route with its policy. A check confirms nothing is served outside the adapter. Tests cover tampered, stale, revoked and ambiguous requests (planned). |

## Working rules

- One small step per turn: explain, edit, walk through every changed line,
  run the smallest check, stop. Advance only when the owner says so.
- `unsafe_code = "forbid"` on every first-party target.
- Add a dependency only when the current step needs it, after checking its
  `unsafe` status. Use established libraries for cryptography and TLS.
- Verify before claiming. Mark what is verified, proposed, or unknown.
- The owner commits. The assistant never commits, stages or pushes.
- Keep the design simple. Explain each new trait, generic or macro with the
  problem it solves.

## Progress

Done (steps 1 to 21h, and 24a to 24e-4). All of it but the signed-token row is
for API keys. Every row but the last is in the core crate:

| Part | What exists |
|---|---|
| Crate | Edition 2021, minimum Rust 1.88, no dependencies by default, `unsafe` forbidden |
| Unverified input | `UnverifiedApiKey`: shape-checked, no `Clone`, redacted `Debug` |
| Fingerprint | `ApiKeyFingerprinter` trait; `Blake3Fingerprinter` behind the `blake3` feature |
| Storage lookup | `ApiKeyStore` trait (async), `ApiKeyRecord` (identity, expiry, status), `Expiry`, `CredentialStatus` |
| Verification | `verify_api_key` creates a `VerifiedCaller<I>`. With the `jwt` feature `verify_jwt` does too; nothing else can |
| Action check | `CallerPermissions`, `authorize_action`, `AuthorizedCaller<I, A>` |
| Resource check | `ResourceStore`, `load_resource` (requires an `AuthorizedCaller`) |
| Profile | `ApiKeyAuthProfile`: one struct per kind of caller owns the fingerprinter and the store |
| Signed token (feature `jwt`, in progress) | `UnverifiedJwt`: shape-checked, no `Clone`, redacted `Debug`. `JwtVerificationKey::hs256(secret)`: key and algorithm together, secret of 32 bytes or more, redacted `Debug`; `with_expiry_leeway(duration)`: 0 by default, at most 300 seconds. `JwtCallerStore` (async): the application's lookup from checked claims to a `JwtCallerRecord` (identity, status). `verify_jwt(token, key, store)`: algorithm, signature and expiry, then the lookup, then the status; gives a `VerifiedCaller<I>`. `JwtAuthProfile`: one kind of token caller (identity, store, name, verification key). `authenticate_jwt_request` and `authorize_jwt_request`: the request checks for `AuthenticatedRoute` and `AuthorizedRoute`, same shape as the API key ones; their compile-time rules are pinned in `jwt/compile_fail_tests.rs`. No adapter support yet |
| Routes | `AuthorizedRoute<P, A>`, `AuthorizedResourceRoute<P, A, S>`, `AuthenticatedRoute<P>`, `PublicRoute`, `PublicRouteKind`, `Method` |
| Request checks | `authorize_api_key_request(route, profile, key)` takes an `AuthorizedRoute` and returns an `AuthorizedCaller`. `authenticate_api_key_request(route, profile, key)` takes an `AuthenticatedRoute` and returns a `VerifiedCaller` |
| Actix adapter (`crates/secure-api-actix`) | `Routes` collects routes and registers one Actix resource per path: `Routes::new().public(route, handler).register(config)`. A known path with an undeclared method answers 405 with `Allow`. `Routes::authenticated(route, profile, handler)` checks the credential before the handler and before the handler's arguments are read; the handler receives the `VerifiedCaller`. `Routes::authorized(route, profile, handler)` does the same for an `AuthorizedRoute` and also checks the action (403 when denied); the handler receives the `AuthorizedCaller`. `Routes::authorized_resource(route, profile, store, handler)` does that for an `AuthorizedResourceRoute`, then reads the id from the path and runs `load_resource`; the handler receives the `AuthorizedCaller` and the resource. Since 24f-2b the second argument is a credential: `ApiKeyHeader(keys)`, or with the `jwt` feature `BearerToken(tokens)` |

Tests, core: 75 unit + 23 doc with all features (stable and 1.88); 42 unit +
16 doc without features. Sixteen of the doc tests (eleven without features) are `compile_fail` tests
that pin the compile-time guarantees. Adapter: 23 unit + 9 doc with all features, 16 unit + 8 doc without; eight of the doc tests (seven without features) are `compile_fail` tests.

## Next steps

Rearranged on 2026-12-09. The framework is completed first. Migrating
Hyperswitch routes starts only after that (owner's decision).

| # | Step | Status |
|---|---|---|
| | **A. Finish the core for API keys** | |
| 19a | Authentication-only routes, the type: `AuthenticatedRoute<P>`; `ProtectedRoute` renamed `AuthorizedRoute` | Done |
| 19b | Authentication-only routes, the check: `authenticate_api_key_request` gives a `VerifiedCaller`; its own error type `ApiKeyAuthenticationError`, with no `ActionDenied` | Done |
| 19c | `authorize_api_key_request` is built on the authentication step: one shared private function `authenticate_presented_key`; its error, renamed `ApiKeyAuthorizationError`, is `Authentication(ApiKeyAuthenticationError)` or `ActionDenied` | Done |
| 19d | `compile_fail` tests: each route type sent through the other's check, and the wrong profile through `authenticate_api_key_request`; the five long ones moved to `src/api_key/compile_fail_tests.rs` | Done |
| 19e | Exact copies of the test stand-ins deleted (all three in `profile.rs`; the fingerprinter in `fingerprint.rs`, `verify.rs`, `authorize.rs`); those tests use `src/test_support.rs` | Done |
| 20 | Credential status: `CredentialStatus { Active, Revoked }` on `ApiKeyRecord`; `verify_api_key` rejects a revoked key with `ApiKeyVerificationError::Revoked` | Done |
| | **B. Actix Web adapter** | |
| 21a | Cargo workspace: the core moved to `crates/secure-api/`; the root `Cargo.toml` holds the member list, shared package fields and the `unsafe` ban. `src/ids.rs` removed | Done |
| 21b | Study turn: `actix-web` checked in scratch crates (version, minimum Rust, features, `unsafe`) and how Actix runs a handler. Nothing added to the repository | Done |
| 21c | `crates/secure-api-actix` created with `actix-web` (default features off); root `resolver = "3"`; `public_route(route, handler)` registers a `PublicRoute` | Done |
| 21d | Route collector `Routes`: `public(route, handler)` adds a route, `register(config)` makes one Actix resource per path with one inner route per method. Replaces the free function `public_route` | Done |
| 21e | `Routes::authenticated(route, profile, handler)`: reads the key header, runs `authenticate_api_key_request`, then reads the handler's arguments and calls it. The profile value must be of the profile the route's type names | Done |
| 21f | `Routes::authorized(route, profile, handler)`: the same with `authorize_api_key_request`; 403 when the action is denied | Done |
| 21g | `compile_fail` tests in the adapter: a value of another profile (both methods), a type that is no profile, an `AuthorizedRoute` given to `authenticated`. README section "With Actix Web" | Done |
| 21h | The adapter runs the resource check before the handler. Design agreed on 2026-12-10: a fourth route type `AuthorizedResourceRoute<P, A, S>` in the core (`S` is the `ResourceStore`), and `Routes::authorized_resource(route, profile, store, handler)` in the adapter. The id is read from the path with Actix's `web::Path<S::Id>` after the key and action checks; the handler is `async fn(AuthorizedCaller, S::Resource, extractor)`. Not found, out of scope and an unreadable id answer 404; a failed lookup 500. Prototype and compile-error codes: scratch `resource_proto/` (stable and 1.85, `actix-web` 4.11.0) | Done |
| 21h-1 | Core type `AuthorizedResourceRoute<P, A, S>` in `src/route.rs`: wraps an `AuthorizedRoute<P, A>` and holds the store's type; `new(method, path, action)`; `authorization()` gives the inner route to `authorize_api_key_request` | Done |
| 21h-2 | Adapter method `Routes::authorized_resource` in `src/authorized_resource.rs`, four tests (ids as `u32`, so no `serde` dev-dependency). `authorization_status` is now `pub(crate)` | Done |
| 21h-3 | `compile_fail` tests for the two rules that protect a check: an `AuthorizedResourceRoute` given to `Routes::authorized`, and a value of another storage given to `Routes::authorized_resource` (one `E0308` each, stable and 1.85). Known limits recorded | Done |
| 21h-4 | README: four kinds of route, a `ResourceStore` step in the quick start, both payment routes are `AuthorizedResourceRoute`s added with `Routes::authorized_resource`, the two new compile errors, a note that the id type must match the path's parameters. The id is a wrapper type `PaymentId(u64)`, so the Actix section asks the reader for `serde` with `derive` (the reader's dependency, not this repository's) | Done |
| | **C. More mechanisms** (each starts with a study turn) | |
| 24a | Study turn for signed tokens (JWT/JWS): what a token proves, how Hyperswitch uses it, which library. Findings are in "Step 24: signed tokens" below. Nothing added to the repository | Done |
| 24b | Minimum Rust raised from 1.85 to 1.88 (root `Cargo.toml`, README), because the chosen token library needs it. The library itself is not added yet: see "Step 24: signed tokens" | Done |
| 24c | `UnverifiedJwt` and `JwtError` in `src/jwt/token.rs`, behind a new `jwt` feature that enables no dependency yet (`jwt = []`). `parse` accepts at most 8192 bytes, only the base64url alphabet and `.`, and exactly three non-empty parts. No `Clone`, redacted `Debug`, no method that reads the header or payload | Done |
| 24d | `jsonwebtoken` 12.0.0 and `serde` added to the `jwt` feature. `JwtVerificationKey` and `JwtKeyError` in `src/jwt/key.rs`; private `checked_claims` in `src/jwt/verify.rs` (algorithm, signature, expiry). Decisions are in "Step 24: signed tokens" | Done |
| 24e | `JwtCallerStore` and `JwtCallerRecord` in `src/jwt/store.rs`; public `verify_jwt` and `JwtVerificationError` in `src/jwt/verify.rs`. `JwtKeyError` is `#[non_exhaustive]`. Decisions are in "Step 24: signed tokens" | Done |
| 24e-2 | Expiry leeway made a setting of the key: `JwtVerificationKey::with_expiry_leeway`, 0 by default, at most 300 seconds, `JwtKeyError::LeewayTooLong`. `serde` with `derive` added as a dev-dependency for a doc example on `JwtCallerStore` | Done |
| 24e-3 | Token profile trait `JwtAuthProfile` in `src/jwt/profile.rs`; `authenticate_jwt_request` with `JwtAuthenticationError` in `src/jwt/authenticate.rs`; `authorize_jwt_request` with `JwtAuthorizationError` in `src/jwt/authorize.rs`; shared test stand-ins in `src/jwt/test_support.rs`. Decisions are in "Step 24: signed tokens" | Done |
| 24e-4 | `src/jwt/compile_fail_tests.rs`: five `compile_fail` tests for the token profile and request checks. Decisions are in "Step 24: signed tokens" | Done |
| 24f-1 | Study turn for tokens in the adapter: where the token is read, and one shape for every mechanism. Findings and the proposed shape are in "Step 24f: the adapter and a second mechanism". Nothing added to the repository | Done |
| 24f-2a | Adapter: sealed trait `RequestCredential` and the `ApiKeyHeader` wrapper, with tests. Nothing uses them yet | Done |
| 24f-2b | Adapter: the three `Routes` methods take a credential (`ApiKeyHeader(keys)`) in place of a bare profile. The two status functions moved next to `ApiKeyHeader`, and everything in `api_key_header.rs` but `ApiKeyHeader` is private. The six route `compile_fail` tests re-read on stable and 1.88: a credential of another profile is now `E0271` (was `E0308`); the other four codes are unchanged. README updated and its code rebuilt and run | Done |
| 24f-2c | Adapter: one shared wrapper in place of the three copies. Proposed to move into step 31: since 24f-2b a new mechanism adds no copy of the three method bodies, so this is tidying only | Proposed: with 31 |
| 24f-3a | Adapter: feature `jwt` (turns on `secure-api/jwt`, no new dependency). `BearerToken<P>` implements `RequestCredential` for every `JwtAuthProfile`; the token is read from `Authorization: Bearer` by the rule in the 24f study. The one-text-header reader moved to `header_text.rs` and both wrappers use it. Unit tests cover the reader and the status mapping; the two trait methods compile but no test calls them yet | Done |
| 24f-3b | Adapter tests with signed tokens. Dev-dependency `jsonwebtoken` (same version and features as the core; `Cargo.lock` gains one line and no package). Stand-in profile `MerchantTokens` in `test_support/jwt.rs`, with the same identity type as `MerchantKeys`. Three tests in `bearer_token.rs`: `authenticate` (valid, and eight refusals that each differ from it in one way), `authorize` (allowed, 403, 401), and two routes through `Routes` (200, 401, 403). One `compile_fail` test: a type that is not a token profile inside `BearerToken` is `E0277` (read in a scratch crate) | Done |
| 24f-3c | README: a "Signed tokens" part under "With Actix Web" (feature, profile, `BearerToken`, answers), and token rows in "Who writes what", "What the compiler rejects", "Errors" and "Status". Two doc comments name `BearerToken`. The README's ten Rust blocks were built and run in a scratch workspace on stable and 1.88; every row of the new table but the revoked one was run there (that one is an adapter test) | Done |
| 24f-4 | Token from a cookie. Needs the `cookies` feature of `actix-web` (adds the `cookie` crate). Skipped for now (owner, 2026-12-14): only when an adopter needs it | Planned |
| 24g | A route that accepts an API key or a token, and the exactly-one-credential rule. Starts with a study turn | Next |
| 25 | HMAC request signature; the adapter captures the body | Planned |
| 26 | Encrypted token (JWE around a JWS) | Planned |
| 27 | Mutual TLS | Planned |
| 28 | Password sign-in as a profile, so sign-in stops being a public route | Planned |
| | **D. Hardening** | |
| 22 | Route listing (every route with its policy; public routes by kind) and a start-up check for the same method and path declared twice. Moved here on 2026-12-10: the owner wants the main functionality first | Deferred |
| 23 | Check that nothing is served outside the adapter (lint or pipeline stage). Builds on the listing of step 22 | Deferred |
| 29 | Tests for tampered, stale, revoked and ambiguous requests across all mechanisms | Planned |
| 30 | Project hygiene: licence (owner chooses), CI on both toolchains, `missing_docs` lint (no item lacks docs as of 2026-12-09), compile the README's code in tests. `README.md` itself was written on 2026-12-09 | Planned |
| 31 | Macros and structure polish, after the main functionality (owner wants to learn macros; shape not decided). Candidates: a private `macro_rules!` so a handler takes several extractors without a tuple; an optional `#[authorized(...)]` attribute above the handler (needs a proc-macro crate); a review of the folder structure | Not decided |
| | **E. After the framework is complete** | |
| | Migrate Hyperswitch, starting with `GET /payments/{payment_id}` | Deferred |

The order is a working order. Revise it when a step shows it is wrong.

A study turn covers: what the mechanism proves, how Hyperswitch uses it, and
which library would do the cryptography, with its `unsafe` status.

## Decisions

Scope:

- **General framework.** Hyperswitch is the first adopter and a source of
  evidence, not the design target. A Hyperswitch detail goes into the core
  only if other applications would need it too.
- **Authentication and authorization both stay.** Authentication must be
  usable on its own (step 19).
- **The colleagues' Haskell library is context only.** We do not copy its
  choices or aim to pass its conformance tests.
- **The demo is finished with.** `../secure-api-demo` was for a presentation.
  Do not design around it.

Proof values:

- **A chain of types.** `UnverifiedApiKey` → `VerifiedCaller<I>` →
  `AuthorizedCaller<I, A>` → `load_resource`. Each has private fields and no
  public constructor, so each can only come from the check before it.
- **The identity type `I` belongs to the application.** Callers differ too
  much between services for a fixed shape.
- **The library owns the sequence; the application supplies lookups.** The
  library must trust those lookups. Only tests can check them.

API key:

- **Fingerprinter and store are separate traits.** The store receives a
  fingerprint, never the key.
- **"No such key" is `Ok(None)`; "lookup failed" is `Err`.** A storage outage
  cannot be mistaken for a wrong key.
- **`Expiry` is an enum (`Never`, `At`), not an `Option`.** A key is expired
  at or after its expiry time.
- **The record carries a status and the library decides (owner's yes,
  2026-12-09).** `CredentialStatus { Active, Revoked }`, `#[non_exhaustive]`,
  in `src/credential.rs` so later mechanisms can share it. The store reports
  the status; `verify_api_key` rejects `Revoked`, before it looks at expiry.
  Reason: both ways of revoking are common. A store that deletes revoked
  rows writes `Active` (one line); a store that keeps them passes its column
  on and cannot leave the question unanswered.
- **The action check is synchronous.** Whatever it needs is loaded into the
  identity during verification.
- **The resource check runs twice.** The application's `find` must be scoped
  to the caller, and the library re-checks the result with `is_in_scope`. An
  adapter shows `NotFound` and `OutOfScope` to the caller as the same "not
  found".

Profile:

- **`ApiKeyAuthProfile`, shape C** (name chosen by the owner). One struct per
  kind of caller owns the fingerprinter and the store and states the
  identity type, a name and a header. Reason: it is the only shape tried
  that rejects the wrong kind of caller at compile time when two kinds share
  a store type.
- **A profile only describes.** It has no method that decides whether a key
  is valid, so an application cannot replace the check.
- **One small profile trait per mechanism**, not one trait that grows a
  field for each mechanism.

Routes:

- **One type per kind of route.** `AuthorizedRoute<P, A>` (credential and
  action), `AuthenticatedRoute<P>` (credential only) and
  `PublicRoute`. Each check accepts only its own type, so sending a route
  through the wrong check is a compile error. Reason for a third type over
  an `AuthorizedRoute` with a placeholder action: the handler's caller type
  (`VerifiedCaller` or `AuthorizedCaller`) is then fixed by the route's
  type, with no placeholder and no run-time case.
- **A route with a resource check is a fourth type (owner, 2026-12-10).**
  `AuthorizedResourceRoute<P, A, S>` wraps an `AuthorizedRoute<P, A>` and
  names the store type `S`. Same reason as above: the handler's shape (with
  or without the loaded resource) is fixed by the route's type. Not chosen:
  one type with a default parameter, `AuthorizedRoute<P, A, S = NoResource>`.
  It gives the same compile errors for a wrong pairing (checked in scratch
  `one_type/`), but needs a placeholder type and a more advanced pattern.
- **No text label for the resource on a route (owner, 2026-12-10).**
  `AuthorizedRoute::new` took a fourth argument such as `"payment"` that no
  check read; it looked like a resource check and was none. Removed with its
  `resource()` accessor. A route's resource is named by the store type `S`
  of an `AuthorizedResourceRoute`.
- **Names (owner, 2026-12-09).** `AuthorizedRoute` was `ProtectedRoute`
  until step 19a. The pair `AuthenticatedRoute` / `AuthorizedRoute` matches
  `VerifiedCaller` / `AuthorizedCaller`.
- **Both checks run one authentication step, and the errors nest.**
  `ApiKeyAuthorizationError` (named `ApiKeyRequestError` until step 19c) is
  `Authentication(ApiKeyAuthenticationError)` or `ActionDenied`. Reason: the
  authentication rules exist once, and an adapter maps the 401 cases once
  for both kinds of route.
- **An `AuthenticatedRoute` states no reason.** It means "any caller of this
  kind", and the library checks no permission for it. Real services need it
  (Hyperswitch: `DashboardNoPermissionAuth`, 26 uses under `routes/`). The
  route listing (step 22) must show these routes apart from authorized ones,
  so a reviewer sees every route that skips the action check.
- **Public routes carry a kind from a closed list.** `PublicRouteKind {
  HealthCheck, SignUp, SignIn }`, `#[non_exhaustive]`. There is no `Other`
  and no free text: a new kind of public route is a reviewed change to this
  library. The kind is a label, not a check.
- **The route's type names its profile.** The field is
  `PhantomData<fn() -> P>`: it holds no profile value, and the route stays
  `Send + Sync` whatever the profile contains. The check takes
  `&AuthorizedRoute<P, A>` and `&P`, so the two must agree.
- **`AuthorizedRoute::new` puts no bound on `P`, and the struct has no
  derives.** `src/route.rs` stays free of any one mechanism, and a derive
  would demand `Debug` and `Clone` of the profile type.
- **Webhooks require a credential, through their own profile.** They are
  not public routes.
- **Sign-in is a public route of kind `SignIn`** until the password profile
  exists (step 28).

Adapter (direction agreed, not built):

- The core never depends on a web framework. The adapter is a separate crate
  in a workspace.
- **Workspace layout: every crate under `crates/`, no package at the root.**
  Reason: with no root package, `cargo test` and `cargo clippy` at the root
  cover every crate by default, so a check cannot silently skip the adapter.
  Shared fields and lints are written once (`[workspace.package]`,
  `[workspace.lints]`).
- One registration call takes method, path, policy and handler, so a route
  cannot be paired with the wrong handler.
- The adapter takes the profile type from the route alone.

Dependencies and tests:

- **No dependencies by default.** `blake3` (1.8.x, default features off) is
  optional, behind the `blake3` feature. It contains `unsafe`; no
  established hashing library is free of it. The owner approved it.
- **No async runtime dependency.** Tests run futures with a small
  hand-written helper.
- **`actix-web` in the adapter crate only** (owner's go-ahead, 2026-12-10), as
  `{ version = "4.11.0", default-features = false }`. 4.11.0 is the version
  Hyperswitch locks. Default features off: 100 packages are built on macOS
  instead of about 150, and the service turns on what it wants (TLS, HTTP/2,
  compression) in its own `Cargo.toml`. Checked on 2026-12-10 by a text
  scan: 71 of those 100 packages contain the `unsafe` keyword (`tokio`,
  `libc`, `mio`, `bytes` lead; `actix-web` itself has 2 blocks). Our own
  code stays `forbid`. Other web frameworks were not scanned.
- **Root `resolver = "3"`** (owner's yes, 2026-12-10; applied in step 21c).
  The newest `actix-web` (4.22.0) needs Rust 1.89; resolver 3 makes Cargo
  pick the newest versions that build on our minimum, 1.85 (it picks
  4.12.1). Checked in a scratch copy on both toolchains. It affects only
  this repository's lock file, not a service that uses the library.
- **Minimum Rust 1.88** (owner's yes, 2026-12-11; step 24b). Reason:
  `jsonwebtoken` 12 declares 1.88, and one minimum for the workspace keeps
  one check command. The lock file was left as it was, so the adapter is
  still tested against `actix-web` 4.12.1; a `cargo update` would now pick
  4.17.0 (dry run). Hyperswitch needs 1.94.1, so it loses nothing.
- **Routes are collected, then registered one Actix resource per path**
  (owner's yes, 2026-12-10; step 21d). Reason: Actix answers 405 with an
  `Allow` header only when all the methods of a path live in one resource,
  and the route listing of step 22 needs the same collection. Every kind
  of route goes through the private `Routes::add`, which applies the
  method check in one place. Paths keep the order they were first added
  in, because Actix tries resources in registration order. Also run in
  scratch against `actix-web` 4.11.0, the lowest version we allow.
- **Path order is the service's job; the adapter does not look for
  unreachable routes** (owner, 2026-12-10). Actix Web tries resources in
  the order they were declared and stops at the first match, so
  `/users/{id}` declared before `/users/me` hides the second. This is
  documented (actix.rs/docs/url-dispatch, "Route Matching") and Actix
  itself detects nothing: registration is a plain `push`
  (`actix-web-4.11.0/src/config.rs:104`) and matching is a loop that
  returns the first match (`actix-router-0.5.7/src/router.rs:54`); 4.22.0
  is the same. Run in scratch with two policies on overlapping paths: the
  request gets the first route's check and handler, so a protected
  handler never runs without its own check. Not chosen: a rule that
  rejects a path covered by an earlier one. It would copy Actix's
  matching into this crate and force us to refuse regex and tail
  patterns, which makes the framework less general.
- **Handler shape `async fn(caller, extractor)`** (step 21e). The proof
  value first, then one Actix extractor: `()` for none, a tuple for
  several. The adapter's wrapper takes `HttpRequest` and `web::Payload`,
  runs the check, and only then calls `Args::from_request`, so a request
  without a valid key is answered before the handler's arguments are read.
- **The profile value is passed at registration as a plain
  `web::Data<P>`** (owner's choice, 2026-12-10; step 21e). The owner needs
  two things from the compiler: a type that is no profile is rejected, and
  the profile is part of the route. Both hold: `P: ApiKeyAuthProfile` is a
  bound, and `AuthenticatedRoute<P>` carries `P`. Run in a scratch crate
  against the real method, on 1.85 and stable with `actix-web` 4.11.0: a
  value of another profile than the route's written type is E0308, no
  value E0061, a type that is no profile E0277, a handler wanting another
  identity E0631, a handler taking no proof E0593. Not pinned by tests in
  the repository until step 21g (done for the first and third). Not chosen: a helper trait `Is` that
  forced the profile type to be written (it rested on how Rust infers
  types, which was observed on two compilers and is not a documented
  guarantee, and it put an obscure trait in the public API); the value
  from Actix app data (a missing value would compile and answer 500 at
  request time).
- **Declare each route in a function with a return type** (convention,
  step 21e), as the README does: `fn admin_route() ->
  AuthenticatedRoute<AdminKeys>`. Rust always requires a return type to be
  written, so the profile is stated at the route and a value of another
  profile is E0308. A route built inline with no type written takes its
  profile from the value; see "Known limits".
- **A request that sends the key header twice is refused with 401**
  (step 21e). Choosing one of two keys would let the sender decide which
  one is checked. Whether Hyperswitch accepts such requests today was not
  checked; look before migrating.
- **Guarantees are pinned by `compile_fail` doc tests.** Because such a test
  passes on any error, each one was also compiled in a scratch crate to read
  the real error code. `trybuild` was rejected: its saved compiler messages
  differ between the two toolchains we test on.
- **`compile_fail` tests that need a long setup live in their own file**,
  `src/api_key/compile_fail_tests.rs` in the core and
  `src/compile_fail_tests.rs` in the adapter (private modules with docs
  only). The adapter pins only the rules that protect a check: the wrong
  profile's value, a type that is no profile, and a route with an action
  added without its action check. A handler of the wrong shape is also a
  compile error but is not pinned: the check runs before any handler, so
  that rule protects no check. The setup is repeated and not pulled in
  with `include!`: a broken include would be a compile error too, and
  every `compile_fail` test would then pass while testing nothing.
  Reason (owner, 2026-12-09): the repeated setup made `authorize.rs` and
  `authenticate.rs` too long to read. The function docs list the rules in
  words. Short `compile_fail` examples stay next to the item they describe.

Proposed by the assistant, waiting for the owner's yes at the step named:

- **Routes are registered with plain function calls for now; macros come
  later as step 31** (agreed with the owner, 2026-12-10). Reason: the
  guarantee comes from the types, so a macro changes only how the call is
  written; Hyperswitch's router registers with function calls (601
  `web::resource(` calls, no `#[get]` style attributes).
- "Nothing is served outside the adapter" is checked in a pipeline stage,
  not only by a lint the service team can remove (step 23).
- A request with zero or more than one credential is rejected; no falling
  back from one mechanism to another (step 24).
- The adapter captures the exact body bytes once, only for routes whose
  mechanism signs the body (step 25).

## Step 24: signed tokens (study of 2026-12-10)

Verified in scratch crates (`jwt_study/`), the crates.io index, the RustSec
advisory database and the library's source. Nothing is in the repository yet.

Shape proposed for the core (not built):

- Token text → signature check with the algorithm and key the profile
  names, never the algorithm the token names → expiry check → the
  application's lookup turns the claims into an identity and a
  `CredentialStatus` → the same `VerifiedCaller<I>`. The action and resource
  checks are reused unchanged.
- The code lives in the core crate behind a `jwt` feature. Reason:
  `VerifiedCaller::new` is `pub(crate)`, so another crate cannot create a
  verified caller, and that rule stays.
- The lookup after the signature check is a required part of the profile,
  and the library always calls it. Reason: a valid signature says nothing
  about a user who was removed after the token was issued. Hyperswitch
  calls its blacklist check by hand in 28 places.

Library: the owner chose `jsonwebtoken` 12.0.0 with `rust_crypto` and a
minimum Rust of 1.88 (2026-12-11). The options compared:

| Option | Minimum Rust | Packages | Verified facts |
|---|---|---|---|
| `jsonwebtoken` 12.0.0, `rust_crypto` (chosen) | 1.88 | 62 | Pure Rust. No advisory matches the resolved versions. Released 2026-11-13. Rejects an empty secret |
| `jsonwebtoken` 10.3.0, `rust_crypto` | 1.85 | 67 | Resolves `rsa` 0.9.10 (RUSTSEC-2023-0071) and `curve25519-dalek` 4.1.3 (RUSTSEC-2026-0620); we would not call either, but an audit reports them |
| `jsonwebtoken` 10.3.0, `aws_lc_rs` | 1.85 | 27 | No advisory matches. Builds AWS's C library (`aws-lc-sys`, about 11,000 `unsafe` lines by text scan) |
| `jsonwebtoken` 9.3.1 (what Hyperswitch locks) | 1.73 | 21 | Old major line on `ring` (C and assembly) |
| Own HS256 on `hmac` + `sha2` | 1.85 | 19 | We would own the token parsing; against "use established libraries" |

- `jsonwebtoken` itself has no `unsafe` line (9.3.1, 10.3.0, 12.0.0, text
  scan) but does not forbid it. In the 12.0.0 tree 30 of 62 packages contain
  the keyword (`libc`, `memchr`, `getrandom`, `sha2` lead).
- Its features are all-or-nothing: `rust_crypto` brings RSA, ECDSA and
  EdDSA code even when only HS256 is used.
- Version 10 and later pick the cryptography backend per process. With
  both backend features on, or neither, the first sign or verify panics at
  run time. 12.0.0 has `CryptoProvider::try_get_default()`, so the check
  can return an error at start-up instead.
- Run on 12.0.0 (stable, 1.93.0) and 10.3.0 (1.85.0) with
  `Validation::new(Algorithm::HS256)`: a wrong secret, a changed payload,
  `alg: none`, an HS384 token, a token without `exp` and plain text are all
  refused; a token made by 9.3.1 the way Hyperswitch makes it is accepted.
  A token that expired 30 seconds ago is accepted: the default leeway is 60
  seconds. Set it on purpose in the profile.
- With `rust-version = "1.85"` and an optional `jsonwebtoken` 12, the crate
  builds on 1.85 with the feature off and fails with it on. One minimum for
  the whole workspace (1.88) is simpler than a minimum per feature.
- Tried in this workspace on 2026-12-11, then taken out again. The lines for
  `crates/secure-api/Cargo.toml` are
  `[features] jwt = ["dep:jsonwebtoken"]` and
  `jsonwebtoken = { version = "12.0.0", default-features = false, features = ["rust_crypto"], optional = true }`.
  They add 55 packages to `Cargo.lock` and change none; the tree is the 62
  packages of the study, except that `cpufeatures` stays at the 0.3.1 the
  lock file already had. All checks pass on stable and 1.88.0, and the core
  without features still builds no dependency. Taken out because no code
  calls the library yet: current stable Cargo warns
  (`cargo::unused_dependencies`), and the working rule says a dependency
  arrives with the step that needs it (step 24d).
- `use_pem` (the library's only default feature) stays off until a profile
  needs a key from a PEM file.
- **Step 24d, what was built and why:**
  - No `jsonwebtoken` type is in our public API. `JwtVerificationKey`
    holds the key and its one algorithm, so the two cannot be mismatched
    and the algorithm never comes from a token. Only `hs256` exists.
  - **HS256 secret of 32 bytes or more** (RFC 7518 section 3.2: a key of
    the hash output's size or larger MUST be used). Stricter than the
    library, which refuses only an empty secret, and than Hyperswitch
    (see the migration notes). It is one constant in `key.rs`.
  - **Expired at or after `exp`** (RFC 7519 section 4.1.4; the rule API
    keys follow). Set with `reject_tokens_expiring_in_less_than = 1`;
    with 0 the library still accepts a token during the second `exp`
    names (`validation.rs:283`). Removing the line fails a test. The
    leeway is in "Step 24e-2" below.
  - The library reads the system clock itself (`validation.rs:268`); a
    test cannot choose the time. The expiry test signs a token with
    `exp` = now, which is refused whenever the check runs.
  - Library defaults kept and not tested by us: `exp` is required; a
    token with an `aud` claim is refused because no audience is expected
    (`validate_aud`). Audience and issuer checks are not offered yet.
  - Errors: the library's `ExpiredSignature` becomes `Expired`; every
    other kind becomes `Invalid`. For an HS256 key built from a secret
    the verifier cannot fail to build (`crypto/rust_crypto/hmac.rs`), so
    `Invalid` never hides a key problem of ours.
  - `checked_claims` is private. Public, it would hand claims to an
    application before the status lookup. `verify_jwt` (step 24e) is its
    only caller outside tests.
  - `serde` (default features off) is a direct dependency only to name
    `DeserializeOwned` for the claims type. It was already in the tree:
    `Cargo.lock` gains the same 55 packages as the trial (126 to 181).
    `serde` 1.0.230 has two `unsafe` lines (`from_utf8_unchecked`).
    The tests use `BTreeMap<String, u64>` as claims, so there is no
    `serde` derive dev-dependency yet.
  - Not built: the start-up check of the cryptography backend with
    `CryptoProvider::try_get_default()`. With only `rust_crypto` on, the
    backend is chosen by the library; another crate in the same build
    that turns on `aws_lc_rs` would bring the run-time panic back.
- **Step 24e, what was built and why:**
  - `verify_jwt(token, key, store)` runs in a fixed order: the key check
    (`checked_claims`), then `store.find(claims)`, then the status. The
    storage receives claims only from a token that passed the key check;
    a test with a storage that always fails pins this.
  - `JwtCallerStore` has three associated types: `Claims`
    (`DeserializeOwned`; the application's own struct, no `exp` field
    needed), `Identity`, `Error`. `find` takes the claims by value and
    returns `Option<JwtCallerRecord<Identity>>`: `None` is "no such
    caller", `Err` is a failed lookup. Same shape as `ApiKeyStore`.
  - `JwtCallerRecord { identity, status }` reuses `CredentialStatus`. It
    has no expiry field: the token carries its own.
  - `JwtVerificationError<E>`: `InvalidToken`, `Expired`, `UnknownCaller`,
    `Revoked`, `Store(E)`. It is separate from `JwtKeyError`: that one is
    raised once at start-up when the key is built, this one per request.
  - `JwtKeyError` is `#[non_exhaustive]` (owner's yes): more key kinds
    will add reasons. Outside the crate a `match` on it needs a `_` arm
    (E0004 without one, checked in a scratch application).
  - Checked from an application outside the crate (scratch
    `jwt_study/outside`, stable and 1.88): a derived claims struct with
    no `exp` field works with `serde`'s `derive` as the application's
    own dependency; `secure_api::jwt::checked_claims` is not reachable
    (E0425).
- **Step 24e-2, what was built and why:**
  - **Expiry leeway is the application's choice: 0 by default, at most
    300 seconds.** A token is refused from `exp` plus the leeway. The
    RFC allows "some small leeway, usually no more than a few minutes";
    zero as the default is ours (the API key rule, and the default of
    PyJWT, jose, jjwt and golang-jwt; `jsonwebtoken` defaults to 60 and
    .NET to 300). The cap keeps a typing mistake from switching the
    expiry check off. Hyperswitch gets the library's 60 seconds today
    (`services/authentication.rs:6346`).
  - The leeway lives in `JwtVerificationKey`, so `verify_jwt` keeps its
    three arguments and a profile needs nothing more. It takes a
    `Duration` and counts whole seconds.
  - The leeway test uses tokens that expired 30 and 60 seconds ago: the
    first is accepted with a 60-second leeway, the second is not.
  - `serde` with `derive` is a dev-dependency of the core crate. It
    changes nothing in `Cargo.lock` and nothing in a normal build (still
    no dependency without features). A dev-dependency cannot be optional,
    so `cargo test` without features now builds `serde`, `serde_derive`,
    `syn`, `quote`, `proc-macro2` and `unicode-ident`.
  - `JwtCallerStore` has a doc example with a derived claims struct.
- **Step 24e-3, what was built and why:**
  - `JwtAuthProfile` has an identity, a store, a name and
    `verification_key()`. It has no item for where the token sits in a
    request (API keys have `HEADER`): `Authorization: Bearer` or a cookie
    is decided with the adapter in 24f.
  - `presented_token` is the token text alone. A text that still has
    `Bearer ` in front is refused as `MalformedToken(InvalidCharacter)`,
    because a space is not in the token alphabet.
  - The two request checks and their error types repeat the API key ones
    line for line. That is known duplication, kept until 24f decides the
    shared shape. The core functions stay either way: they are the checks
    an application without the adapter calls.
  - A route with a resource check needs no third function:
    `authorize_jwt_request` takes `route.authorization()`, then
    `load_resource` runs, as the adapter already does for API keys
    (`authorized_resource.rs`).
  - Shared test stand-ins (`sign`, `token_for`, `TwoUserStore`,
    `UserTokens`) are in `jwt/test_support.rs`; `verify.rs` uses them too.
  - Checked from an application outside the crate (scratch
    `jwt_study/outside`, `profile_app`): both checks pass with a token it
    signed itself; a profile of another type, an `AuthenticatedRoute`
    given to `authorize_jwt_request`, and a `VerifiedCaller` given where
    an `AuthorizedCaller` is required each fail with one E0308.
- **Step 24e-4, what was built and why:**
  - Five `compile_fail` tests: the wrong profile and the wrong route type
    for each of the two request checks (one `E0308` each), and a profile
    whose storage returns another identity (one `E0271`). Each was built
    in a scratch crate on stable and 1.88, and each compiles once its one
    fault is removed.
  - Not tested: a `PublicRoute` given to `authorize_jwt_request` (refusing
    it protects nothing), and a `VerifiedCaller` given where an
    `AuthorizedCaller` is required (two different structs).
  - **Found for 24g:** a route's type names a profile, not a mechanism. A
    struct that implements both `ApiKeyAuthProfile` and `JwtAuthProfile`
    is accepted by both request checks for the same route (checked in
    scratch `both_profiles`). A profile of one mechanism is refused by the
    other's check (`E0277`). "Key or token" must not be built by putting
    both traits on one struct and letting the caller of the check choose.
- **Names mirror `api_key`:** module `jwt`, `UnverifiedJwt`, `JwtError`,
  `JwtCallerStore`, `verify_jwt`, `JwtAuthProfile`,
  `authenticate_jwt_request`, `authorize_jwt_request`.
- **The shape check never refuses what the library accepts, except by
  length.** 14 odd inputs were given to a prototype of `parse` and to
  `jsonwebtoken` 12.0.0 (scratch `jwt_study/shape12`): the library refuses
  every input `parse` refuses. The library has no length limit; Actix
  accepts up to 131,072 bytes of headers (`actix-http` 3.11.2,
  `h1/decoder.rs`). 8192 is our choice, not a standard: a token with
  Hyperswitch's claims is 377 bytes. It is a constant; a profile cannot
  raise it yet.
- An empty third part (`a.b.`) is refused as `NotThreeParts`. That is the
  form of a token with no signature.
- Reading the token out of `Authorization: Bearer ...` or a cookie is the
  adapter's job (step 24f). Hyperswitch strips the exact prefix `Bearer `
  and does not trim (`services/authentication.rs:6402`).


## Step 24f: the adapter and a second mechanism (study of 2026-12-13)

Verified in a scratch crate (`shape24f`, stable and 1.88, Actix Web
4.12.1), RFC 6750, RFC 9110 and the Hyperswitch clone.

- **The problem.** The adapter's three methods require
  `P: ApiKeyAuthProfile` and read `P::HEADER`. A token profile cannot be
  passed to them. A method per mechanism would be three new methods for
  every mechanism, each a copy of the same 30-line wrapper.
- **One trait for both profile traits is not possible directly:** two
  blanket impls (`impl<P: ApiKeyAuthProfile> T for P` and
  `impl<P: JwtAuthProfile> T for P`) are rejected (E0119).
- **Proposed shape: the registration call names how the credential is
  presented.** `routes.authenticated(route, ApiKeyHeader(keys), handler)`
  and `routes.authenticated(route, BearerToken(tokens), handler)`. The two
  wrappers are adapter types that implement one adapter trait,
  `RequestCredential` (`type Profile`, `type Identity`, and methods that
  turn a request into a checked caller or a status code). The
  route declarations and the core crate do not change. Where the
  credential sits in a request is an adapter matter, so it is named in
  the adapter. A cookie later is a third wrapper.
  - Checked in the prototype: both mechanisms through one `authenticated`
    and one `authorized`; a wrapper of another profile, a token profile
    in `ApiKeyHeader`, and an `AuthorizedRoute` given to `authenticated`
    do not compile; 401, 403 and 200 as for API keys.
  - The trait must be sealed (a private supertrait), so only the adapter
    implements it. Left open, an application type can declare
    `Profile = PartnerTokens` and check with the user profile, and it
    compiles. Sealing checked from a second crate: E0277, and E0603 for
    the private module (stable and 1.88, no clippy warning).
  - The application implements no new trait: it writes profiles only.
  - Also compiles, with no new trait: a method per mechanism
    (`authenticated_api_key`, `authenticated_jwt`) over one private helper
    that takes the authentication step as a closure. Cost: three public
    methods per mechanism and per place a credential can sit.
  - **Decided by the user: the trait.** A new mechanism must be easy to
    add.
  - **The trait has two methods, `authenticate` and `authorize`, and each
    calls the core's request check for its mechanism.** The adapter stays
    thin and the order of the checks stays in the core, which is where it
    is tested. Tried in a scratch copy of the repository: the three
    methods switched to the trait and the 14 existing adapter tests passed
    unchanged (stable and 1.88). Not chosen: one `authenticate` method with
    the adapter calling `authorize_action` itself, which would leave the
    core's request checks unused by the adapter.
  - Cost: the API key call changes from `keys` to `ApiKeyHeader(keys)`,
    and the wrong-profile error becomes E0271 or E0277 in place of E0308.
  - Not chosen: a method per mechanism (grows by three per mechanism);
    wrappers in the route's type (`AuthenticatedRoute<ApiKey<P>>`, every
    declaration gets longer); a method on the profile that the
    application writes (the profile would stop being a description only).
- **Where the token is read: `Authorization: Bearer <token>` first.**
  RFC 6750 section 2.1: `credentials = "Bearer" 1*SP b64token`, and a
  server MUST support this method. RFC 9110 section 11.1: the scheme name
  is case-insensitive. Proposed rule: the header sent once; scheme
  `Bearer` in any letter case; one or more spaces; the rest is the token
  and goes to `UnverifiedJwt::parse`, which refuses a trailing space. No
  header, another scheme, or the header sent twice: 401.
- Hyperswitch (`services/authentication.rs:4992`, `parse_jwt_payload`):
  the token comes from `Authorization` with the exact prefix `Bearer `, or
  from the cookie `login_token` when `force_cookies` is true. Every
  shipped config has `force_cookies = false`.
- `HttpRequest::cookie` exists only with the `cookies` feature of
  `actix-web` (off in our build), which adds the `cookie` crate. Cookies
  are their own later step.
- The adapter needs its own `jwt` feature that turns on `secure-api/jwt`.
  Its tests sign their tokens with a dev-dependency on `jsonwebtoken`
  (24f-3b). Fixed token strings would also work (`exp` of 1 is always
  expired), but each test would then hold a blob nobody can read. Cost: a
  dev-dependency cannot be optional (Cargo refuses it), so the adapter's
  tests build the `jsonwebtoken` tree with the feature off too (146
  packages against 100). An application that uses the adapter does not
  get it.

## Known limits and open questions

- **Profile inference.** If a route's type is never written, Rust takes `P`
  from the profile passed to the check, so the wrong profile compiles. A
  `static`, a function's return type and a struct field all force the type
  to be written. The adapter must close this by taking `P` from the route.
- The wrong-profile guarantee is between types. Choosing the right profile
  value per request (per tenant, for example) is the adapter's job.
- A route accepts one profile. "API key or JWT" is step 24.
- The route's profile is visible only in its type. A name accessor comes
  with the route listing (step 22).
- Route constructors are not `const fn` yet. Add when the adapter needs
  `static` routes.
- `HEADER` is plain text and unchecked. It cannot describe "a named part of
  the `Authorization` header". Revisit in the adapter.
- Lookup by fingerprint assumes a repeatable hash. A service that stores
  salted hashes (bcrypt, Argon2) needs a lookup by key id instead. Not
  built.
- The library trusts the status a store reports. A store that keeps
  revoked rows and still writes `Active` is wrong, and only review catches
  it.
- `CredentialStatus` has two states. A reversible "disabled" is reported as
  `Revoked` until an adopter needs logs to tell them apart.
- The README's Rust blocks are not compiled by `cargo test`. On 2026-12-10
  a script took the blocks out of `README.md` and built two scratch crates
  from them (core only; with Actix Web 4.12.1 and `serde`), on stable and
  1.85.0, and every row of the README's two tables was run. Done again on
  2026-12-14 for the token block (stable and 1.88). Re-check them
  when a public name changes (step 30 automates this).
- The key's memory is not wiped on drop (would need `zeroize`).
- A crate gets the `unsafe` ban only if its `Cargo.toml` says
  `[lints] workspace = true`. Leave it out and `unsafe` compiles (checked in
  a scratch copy). Every new crate must have it; step 30 adds a CI check.
- A failed check is answered with a status code and nothing else: no
  body, no `WWW-Authenticate` header (RFC 9110 section 15.5.2 and RFC 6750
  section 3 say a 401 MUST carry one; fixing it changes what
  `RequestCredential` returns), and the reason (missing, unknown,
  revoked, expired, lookup failed) is dropped, not logged. An application
  cannot change the answer yet. Needs a hook before the Hyperswitch
  migration.
- A route built inline with no profile type written
  (`.authenticated(AuthenticatedRoute::new(..), keys, handler)`) takes its
  profile from `keys`. Passing the wrong profile's value then compiles
  when both profiles have the same identity type. Accepted by the owner.
  Avoided by declaring routes in functions; the macros of step 31 could
  enforce that, and the route listing of step 22 shows each route's
  profile for review.
- `Routes::authenticated`, `Routes::authorized` and
  `Routes::authorized_resource` repeat about twenty
  lines (read the key, answer a failure, read the arguments, call the
  handler). Kept apart for now so each reads top to bottom; revisit when a
  second credential type arrives (step 24), which is when the shared shape
  becomes clear.
- `Routes::authorized_resource` reads the id from the path only, and loads
  one resource per route. An id in the body or the query, or a second
  resource, is still loaded by hand with `load_resource`.
- The id type must match the path's parameters, and a mismatch is found only
  at request time: every request is answered an empty 404 and the handler
  never runs (checked in scratch `two_params/`, `actix-web` 4.11.0). A path
  with two parameters needs a struct whose field names are the parameter
  names, or a tuple in path order; a single value or a newtype fails with
  "wrong number of parameters", a wrong field name with "missing field".
  Plain Actix has the same rule but puts the reason in the 404 body; the
  adapter drops it, like every other refusal reason.
- The resource check is for routes that choose `AuthorizedResourceRoute`.
  Nothing detects an `AuthorizedRoute` on a path with an id, and a handler
  can still query storage directly.
- `ResourceAccessError::OutOfScope` means the store's `find` does not
  filter. The adapter answers 404 and reports it nowhere (no hook yet).
- A handler takes exactly one extractor after the proof value. Several
  extractors without a tuple is a candidate for step 31.
- `Routes` does not validate what it collects. The same method and path
  declared twice compiles and the first is served, the second never
  (checked in scratch). A start-up check for that is deferred with step
  22. Path order is the service's job; see "Path order" under Decisions.
- A route's path is what Actix sees inside `configure`. Under a
  `web::scope("/v1")` the served path has the prefix but the declaration
  does not. Settle with the route listing (step 22).
- With resolver 3 the lock file tests the adapter against `actix-web`
  4.12.1 only. A CI job on the newest versions belongs to step 30.
- Shared test stand-ins live in `src/test_support.rs`. The stores in the
  `verify.rs`, `authorize.rs` and `store.rs` tests differ on purpose
  (expiry field, identity with permissions) and stay local.

## Layout

```
Cargo.toml               workspace: members, shared package fields, lint levels
crates/secure-api/       the core crate; every `src/` path in this file is inside it
  Cargo.toml             name, description, the `jwt` feature, the optional `blake3` dependency, the `serde` dev-dependency
crates/secure-api-actix/ the Actix Web adapter; its files are listed at the end
README.md                what the crate is, quick start, status
docs/PLAN.md             this file
src/lib.rs               crate root: module list only
src/caller.rs            VerifiedCaller
src/credential.rs        CredentialStatus
src/action.rs            CallerPermissions, authorize_action, AuthorizedCaller
src/resource.rs          ResourceStore, load_resource, ResourceAccessError
src/route.rs             AuthorizedRoute, AuthorizedResourceRoute, AuthenticatedRoute, PublicRoute, PublicRouteKind, Method
src/test_support.rs      helpers and stand-ins shared by unit tests (test builds only)
src/api_key.rs           child module list and re-exports only
src/api_key/key.rs           UnverifiedApiKey, ApiKeyError
src/api_key/fingerprint.rs   ApiKeyFingerprint, ApiKeyFingerprinter
src/api_key/store.rs         ApiKeyStore, ApiKeyRecord, Expiry
src/api_key/profile.rs       ApiKeyAuthProfile
src/api_key/verify.rs        verify_api_key, ApiKeyVerificationError
src/api_key/authenticate.rs  authenticate_api_key_request, ApiKeyAuthenticationError, authenticate_presented_key (private)
src/api_key/authorize.rs     authorize_api_key_request, ApiKeyAuthorizationError
src/api_key/compile_fail_tests.rs   no code: compile_fail doc tests for the two request checks
src/api_key/blake3_fingerprint.rs   Blake3Fingerprinter (feature `blake3`)
src/jwt.rs               child module list and re-exports only (feature `jwt`)
src/jwt/token.rs             UnverifiedJwt, JwtError
src/jwt/key.rs               JwtVerificationKey, JwtKeyError
src/jwt/store.rs             JwtCallerStore, JwtCallerRecord
src/jwt/verify.rs            verify_jwt, JwtVerificationError; checked_claims and TokenCheckError (private)
src/jwt/profile.rs           JwtAuthProfile
src/jwt/authenticate.rs      authenticate_jwt_request, JwtAuthenticationError
src/jwt/authorize.rs         authorize_jwt_request, JwtAuthorizationError
src/jwt/test_support.rs      stand-ins shared by the jwt unit tests (test builds only)
src/jwt/compile_fail_tests.rs   no code: tests for what must not compile

crates/secure-api-actix/src/lib.rs      module list and re-exports only
crates/secure-api-actix/src/method.rs   actix_method: core Method to Actix Method (private)
crates/secure-api-actix/src/routes.rs   Routes: new, add (private), register
crates/secure-api-actix/src/public.rs   Routes::public
crates/secure-api-actix/src/authenticated.rs  Routes::authenticated
crates/secure-api-actix/src/authorized.rs     Routes::authorized
crates/secure-api-actix/src/authorized_resource.rs  Routes::authorized_resource; resource_status (private)
crates/secure-api-actix/src/compile_fail_tests.rs  no code: compile_fail doc tests for the three methods that take a credential, and for the sealed trait; the `BearerToken` one is on an empty module behind the `jwt` feature
crates/secure-api-actix/src/credential.rs     RequestCredential (sealed): Profile, Identity, authenticate, authorize
crates/secure-api-actix/src/api_key_header.rs ApiKeyHeader<P> (implements RequestCredential); private: authentication_status, authorization_status
crates/secure-api-actix/src/bearer_token.rs   BearerToken<P> (implements RequestCredential; feature `jwt`); private: bearer_token (the text after `Bearer`), authentication_status, authorization_status
crates/secure-api-actix/src/header_text.rs    single_header_text (one text header, or refused), UnreadableHeader (both crate-private)
crates/secure-api-actix/src/test_support.rs   stand-ins for this crate's unit tests
crates/secure-api-actix/src/test_support/jwt.rs  token stand-ins (feature `jwt`): MerchantTokens, signed_token, token_for
```

Rules:

- Group by feature, not by kind of code. No `types/` or `helpers/` folders.
- One concept per file, with its unit tests at the bottom.
- A feature with several files is `src/name.rs` plus `src/name/`. The parent
  file declares private child modules and re-exports their public items, so
  users see one flat path (`secure_api::api_key::X`).
- Each authentication method is its own feature folder (`api_key/`, later
  `jwt/`).

## Checks

Run from the repository root after every step. With no package at the root,
each command covers every crate in `crates/`:

```
cargo fmt --check
cargo test
cargo test --all-features
cargo +1.88.0 test --all-features
cargo clippy --all-features --all-targets
cargo doc --no-deps --all-features
```

## Notes for the Hyperswitch migration (phase E)

Kept short so the facts are not looked up twice. Source: the clone at
`../hyperswitch`, commit `e79dd4c3`, v1 code path. Paths are relative to
`crates/router/src`. Re-check line numbers before relying on them.

- Building Hyperswitch needs Rust 1.94.1 or later.
- Route registration carries no security information (`routes/app.rs`,
  about 460 `web::resource` calls). Each handler passes an authenticator to
  `server_wrap` (about 500 calls). So each migrated route needs two edits:
  its registration line and its handler.
- API-key verification is at `services/authentication.rs:717`: keyed BLAKE3,
  stored as hex text, looked up in the `api_keys` table, then expiry, then
  the merchant. The key text is trimmed first; ours is not.
- API keys have no action check there. Permissions are checked only on the
  JWT branch. Resource scope is enforced by the storage query alone.
- State is built per request from the `x-tenant-id` header before
  authentication, so a profile value is per request.
- Secret keys and publishable keys are both read from the `api-key` header
  but use different lookups. The admin key is a named part of the
  `Authorization` header.
- About 17 handlers use `auth::NoAuth`. Several fit none of today's three
  public kinds (OIDC discovery, JWKS, password reset, e-mail verification,
  feature matrix). Add general kinds before migrating them.
- Connector webhooks may be processed, under a rate limit, when signature
  verification fails and is not mandatory. Not modelled here.
- Revoking a key deletes its row, so its store would always report `Active`.
- Tokens (`services/authentication.rs`, `services/jwt.rs`): `jsonwebtoken`
  9.3.1, HS256 with one shared secret (`jwt_secret`), lifetime 2 days.
  Claims: user, merchant, role, org, profile, optional tenant, `exp`. Read
  from `Authorization: Bearer`, or from the `login_token` cookie when
  `force_cookies` is on.
- Every shipped config file has `jwt_secret = "secret"` (6 bytes), and
  start-up validation refuses only an empty one
  (`configs/validations.rs:11`). `JwtVerificationKey::hs256` needs 32
  bytes. The length of the production secret is unknown.
- After the signature check, `JWTAuth` (line 5023) checks the user and role
  blacklist in Redis, the tenant, the role's permission, then loads the
  merchant and profile. The blacklist check is called by hand in 28 places.
- "API key or token" is `auth_type(default, jwt, headers)` (line 6468), 183
  calls under `routes/`. It picks the token when `Authorization` starts
  with `Bearer`, or when there is no `Authorization` and the cookie has
  `login_token`. A request with both an API key and a token is not refused:
  the token wins. Whether real clients send both is unknown; look before
  migrating, because our rule refuses such a request.
