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

Rust is in `~/.cargo/bin`. Two toolchains are installed: current stable
(1.100.0) and 1.85.0, the minimum version the crate declares.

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

Done (steps 1 to 20). All of it is in the core crate, for API keys:

| Part | What exists |
|---|---|
| Crate | Edition 2021, minimum Rust 1.85, no dependencies by default, `unsafe` forbidden |
| Unverified input | `UnverifiedApiKey`: shape-checked, no `Clone`, redacted `Debug` |
| Fingerprint | `ApiKeyFingerprinter` trait; `Blake3Fingerprinter` behind the `blake3` feature |
| Storage lookup | `ApiKeyStore` trait (async), `ApiKeyRecord` (identity, expiry, status), `Expiry`, `CredentialStatus` |
| Verification | `verify_api_key`: the only code that creates a `VerifiedCaller<I>` |
| Action check | `CallerPermissions`, `authorize_action`, `AuthorizedCaller<I, A>` |
| Resource check | `ResourceStore`, `load_resource` (requires an `AuthorizedCaller`) |
| Profile | `ApiKeyAuthProfile`: one struct per kind of caller owns the fingerprinter and the store |
| Routes | `AuthorizedRoute<P, A>`, `AuthenticatedRoute<P>`, `PublicRoute`, `PublicRouteKind`, `Method` |
| Request checks | `authorize_api_key_request(route, profile, key)` takes an `AuthorizedRoute` and returns an `AuthorizedCaller`. `authenticate_api_key_request(route, profile, key)` takes an `AuthenticatedRoute` and returns a `VerifiedCaller` |

Tests: 47 unit + 16 doc with all features (stable and 1.85); 41 unit + 16 doc
without features. Eleven of the doc tests are `compile_fail` tests that pin
the compile-time guarantees.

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
| 21b | The adapter crate `crates/secure-api-actix` and the `actix-web` dependency (starts with the dependency's `unsafe` status and a study of how Actix runs handlers) | Next |
| 21c | One registration call takes method, path, policy and handler; the library runs the check before the handler | Planned |
| 22 | Route listing (every route with its policy; public routes by kind) and start-up validation | Planned |
| 23 | Check that nothing is served outside the adapter (lint or pipeline stage) | Planned |
| | **C. More mechanisms** (each starts with a study turn) | |
| 24 | Signed token (JWT/JWS); how a route accepts more than one mechanism; the exactly-one-credential rule | Planned |
| 25 | HMAC request signature; the adapter captures the body | Planned |
| 26 | Encrypted token (JWE around a JWS) | Planned |
| 27 | Mutual TLS | Planned |
| 28 | Password sign-in as a profile, so sign-in stops being a public route | Planned |
| | **D. Hardening** | |
| 29 | Tests for tampered, stale, revoked and ambiguous requests across all mechanisms | Planned |
| 30 | Project hygiene: licence (owner chooses), CI on both toolchains, `missing_docs` lint (no item lacks docs as of 2026-12-09), compile the README's code in tests. `README.md` itself was written on 2026-12-09 | Planned |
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

- **One type per kind of route.** `AuthorizedRoute<P, A>` (credential,
  action, resource), `AuthenticatedRoute<P>` (credential only) and
  `PublicRoute`. Each check accepts only its own type, so sending a route
  through the wrong check is a compile error. Reason for a third type over
  an `AuthorizedRoute` with a placeholder action: the handler's caller type
  (`VerifiedCaller` or `AuthorizedCaller`) is then fixed by the route's
  type, with no placeholder and no run-time case.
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
- **Guarantees are pinned by `compile_fail` doc tests.** Because such a test
  passes on any error, each one was also compiled in a scratch crate to read
  the real error code. `trybuild` was rejected: its saved compiler messages
  differ between the two toolchains we test on.
- **`compile_fail` tests that need a long setup live in their own file**,
  `src/api_key/compile_fail_tests.rs` (a private module with docs only).
  Reason (owner, 2026-12-09): the repeated setup made `authorize.rs` and
  `authenticate.rs` too long to read. The function docs list the rules in
  words. Short `compile_fail` examples stay next to the item they describe.

Proposed by the assistant, waiting for the owner's yes at the step named:

- "Nothing is served outside the adapter" is checked in a pipeline stage,
  not only by a lint the service team can remove (step 23).
- A request with zero or more than one credential is rejected; no falling
  back from one mechanism to another (step 24).
- The adapter captures the exact body bytes once, only for routes whose
  mechanism signs the body (step 25).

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
- `resource` on a route is a text label that no code ties to the
  `ResourceStore` the handler uses.
- Lookup by fingerprint assumes a repeatable hash. A service that stores
  salted hashes (bcrypt, Argon2) needs a lookup by key id instead. Not
  built.
- The library trusts the status a store reports. A store that keeps
  revoked rows and still writes `Active` is wrong, and only review catches
  it.
- `CredentialStatus` has two states. A reversible "disabled" is reported as
  `Revoked` until an adopter needs logs to tell them apart.
- The README's Rust blocks are not compiled by `cargo test`. They were
  joined into one scratch program and run by hand on 2026-12-09. Re-check
  them when a public name changes (step 30 automates this).
- The key's memory is not wiped on drop (would need `zeroize`).
- A crate gets the `unsafe` ban only if its `Cargo.toml` says
  `[lints] workspace = true`. Leave it out and `unsafe` compiles (checked in
  a scratch copy). Every new crate must have it; step 30 adds a CI check.
- Shared test stand-ins live in `src/test_support.rs`. The stores in the
  `verify.rs`, `authorize.rs` and `store.rs` tests differ on purpose
  (expiry field, identity with permissions) and stay local.

## Layout

```
Cargo.toml               workspace: members, shared package fields, lint levels
crates/secure-api/       the core crate; every `src/` path in this file is inside it
  Cargo.toml             name, description, the optional `blake3` dependency
README.md                what the crate is, quick start, status
docs/PLAN.md             this file
src/lib.rs               crate root: module list only
src/caller.rs            VerifiedCaller
src/credential.rs        CredentialStatus
src/action.rs            CallerPermissions, authorize_action, AuthorizedCaller
src/resource.rs          ResourceStore, load_resource, ResourceAccessError
src/route.rs             AuthorizedRoute, AuthenticatedRoute, PublicRoute, PublicRouteKind, Method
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
cargo +1.85.0 test --all-features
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
