# secure-api plan

This file is the project's memory. It records the goal, the decisions made so
far with their evidence, and what is still unknown. Update it at the end of
every step.

## How to resume

1. Read this file top to bottom.
2. Find the row marked "Next" in the Steps table. That is the current step.
3. Run `cargo test --all-features` and `cargo +1.85.0 test --all-features`
   to confirm the tree is healthy.
4. Run `git status` to see whether the last step's changes are committed.

Rust is installed in `~/.cargo/bin`. The Hyperswitch source used as evidence
is a shallow clone at `../hyperswitch`.

## Goal

A reusable Rust framework for API authentication and authorization. The core
is independent of any web framework and of any one application.

Hyperswitch is the first application to adopt it, not the thing it is built
for (clarified by the owner on 2026-11-26). Hyperswitch was chosen because it
is large and uses most kinds of authentication and authorization, so it is a
good test of coverage. Consequences:

- Hyperswitch is evidence of what real applications need. A Hyperswitch
  detail goes into the core only if other applications would need it too.
- The core should cover the common credential kinds (API key, signed token,
  webhook signature, internal caller) and make adding another kind a matter
  of adding code, not changing existing code.
- Hyperswitch joins through an Actix Web adapter.

Every exposed route must declare who can call it, what proof it requires, what
action it permits, and which resources the caller can access. Public routes
declare that explicitly. A request that fails a required check stops before
the protected operation runs.

## Where each guarantee comes from

| When | Guarantee |
|---|---|
| Compile time | The route-registration API requires a security policy. |
| Request time | The framework verifies the credential and produces a trusted caller identity. The framework then runs the action check, and runs the resource scope check when the handler loads the resource through `load_resource`. The application supplies the rules for both (`permits`, scoped `find`, `is_in_scope`). |
| Release time | Route inventory and tests verify coverage. Deployment checks verify TLS on every covered hop. |

## Working rules

- One small step per turn. Explain every line, run the smallest check, stop.
- `unsafe_code = "forbid"` on all first-party targets.
- Add a dependency only when the current step needs it, with its `unsafe`
  status investigated first.
- Separate what is verified, what is proposed, and what is unknown.
- The assistant leaves changes uncommitted; the repository owner reviews the
  diff and commits.



## Steps

| # | Step | Status |
|---|---|---|
| 1 | Create the crate; forbid `unsafe` in lib, tests, examples | Done |
| 2 | Research how Hyperswitch authenticates `GET /payments/{payment_id}` | Done |
| 3 | Upgrade toolchain; add this plan; declare minimum Rust version; first commit | Done |
| 4 | `MerchantId` and `PaymentId` as distinct validated types | Done |
| 5 | `UnverifiedApiKey`: shape-checked, redacted in debug output | Done |
| 6 | `VerifiedCaller` with a crate-private constructor | Done |
| 7 | `ProfileId` and `ProfileScope` on the caller | Done |
| 8 | Trait for turning a submitted key into its stored fingerprint | Done |
| 9 | Make `VerifiedCaller` generic over the application's identity type | Done |
| 10 | Trait for the application's key-record lookup (async) | Done |
| 11 | `verify_api_key`: unverified key in, `VerifiedCaller` out (decision 1) | Done |
| 12 | Action check against the caller (decision 2) | Done |
| 13 | Resource scope check (decision 3) | Done |
| 14 | `Route`: a route description that cannot exist without a policy | Done |
| 15 | `authorize_api_key_request`: run a `Route`'s policy (credential and action) | Done |
| 16 | `Blake3Fingerprinter` behind the optional `blake3` feature; minimum Rust 1.85 | Done |
| 17 | Demo without a web server: `examples/payments_demo.rs` and `docs/DEMO.md` | Done (example removed 2026-12-08) |
| 17a | Separate demo service `../secure-api-demo` (Actix Web, real HTTP routes) | Done |
| 18 | Profile trait `ApiKeyAuthProfile` (shape C; name chosen by the owner): one struct per kind of caller owns the fingerprinter and store and states the identity, name and header | Done |
| 18a | Design turn: how a route names its profile and what a public route looks like | Done (two types; public routes carry a kind) |
| 18b | The check takes a profile instead of a separate fingerprinter and store | Done |
| 18c | Two route types: `PublicRoute` with a `PublicRouteKind` (closed list), and `ProtectedRoute<A>` in place of `Route<A>`; the check accepts only `ProtectedRoute` | Done |
| 18d | `ProtectedRoute<P, A>` carries its profile type; `Credential` and `ApiKeyNotAccepted` removed; `compile_fail` tests for the wrong profile, a mismatched store identity, and a public route sent through the check | Next |
| 19 | Authentication-only routes: a policy with no action or resource, giving a `VerifiedCaller` | Planned |
| 20 | Credential status (`Active`, `Revoked`) on `ApiKeyRecord`, decided by the library | Planned |
| 21 | Cargo workspace and the Actix Web adapter crate (`secure-api-actix`): the library runs the check; registration requires a `Route` | Planned |
| 22 | Check that nothing is served outside the adapter (lint or pipeline stage), plus the route inventory | Planned |
| 23 | Mechanism: signed token (JWT/JWS), and with it the exactly-one-credential rule | Planned |
| 24 | Hyperswitch proof of concept on `GET /payments/{payment_id}` | Planned |
| 25 | Mechanism: HMAC request signature; the adapter captures the body | Planned |
| 26 | Mechanism: encrypted token (JWE around a JWS) | Planned |
| 27 | Mechanism: mutual TLS | Planned |
| 28 | Tests for tampered, stale, revoked and ambiguous requests; start-up validation; no-bypass build check | Planned |
| 29 | Mechanism: password sign-in as a profile, so sign-in stops being a public route (owner, 2026-12-09: after the main steps) | Planned |

Rows marked "Planned" are a working order, not a commitment. Revise them when
a step shows the plan is wrong.

Each mechanism step (23, 25, 26, 27) starts with a study turn before any
code: what the mechanism proves, how the Haskell design and Hyperswitch use
it, and which library would do the cryptography, with its `unsafe` status
(owner's instruction, 2026-12-08). The Haskell design's "bearer" mechanism
is an opaque token looked up in storage; whether our API key already covers
it is to be checked in step 23.

## Decisions

**Toolchain.** Develop on current stable (1.100.0 on 2026-11-26). Declare
`rust-version = "1.85"` and edition 2021, and check with `cargo +1.85.0` so the
claim stays tested (1.84 until step 16; raised for blake3 1.8.8). Hyperswitch needs at least 1.94.1 (`Cargo.toml:5` in its
workspace), which only constrains whoever builds Hyperswitch.

**Split of responsibility (proposed).** The framework owns the sequence
(extract credential, verify, produce caller, check action, check resource),
the verified-caller type with a private constructor, and generic verification
logic. The application supplies data lookups through a trait. The framework
must trust those lookups; only tests can check them.

**API-key fingerprint.** `ApiKeyFingerprinter` in `src/api_key.rs` is a trait
with one method that turns an `UnverifiedApiKey` into an `ApiKeyFingerprint`
(a wrapper around bytes). The application chooses the algorithm by choosing
the implementation, so the core depends on no hashing library. It is separate
from the storage lookup so that the lookup only ever receives a fingerprint,
never the key. No real implementation exists yet; the tests use a stand-in.
Proposed: provide BLAKE3 keyed hashing first, because Hyperswitch's `api_keys`
table stores BLAKE3 hashes, and add others (for example HMAC-SHA-256) when an
adopter needs them.

**Resource check.** `src/resource.rs`. The application implements
`ResourceStore` once per kind of resource: associated types `Identity`, `Id`,
`Resource`, `Error`; an async `find(identity, id)` that must itself be limited
to the identity's scope (as Hyperswitch's query is,
`crates/router/src/core/payments/helpers.rs:164`); and a synchronous
`is_in_scope(identity, resource)`. `load_resource(&authorized, &id, &store)`
requires an `AuthorizedCaller`, runs `find`, then runs `is_in_scope` on the
result. Errors: `NotFound`, `OutOfScope` (the lookup returned something it
should have filtered out: a bug in the application's query, caught before
the data is handed over), `Store(E)`. An adapter must show `NotFound` and
`OutOfScope` to the API caller as the same "not found" and should log
`OutOfScope` loudly. The second check is the framework's own addition;
Hyperswitch relies on the query alone.

**ID validation.** `MerchantId` and `PaymentId` accept 1 to 64 bytes of ASCII
letters, digits, `_`, and `-`. This matches Hyperswitch, where both are
`LengthId<64, 1>` (`crates/common_utils/src/macros.rs:161`,
`crates/common_utils/src/consts.rs:109` and `:118`). One deliberate
difference: Hyperswitch trims surrounding whitespace before validating
(`crates/common_utils/src/id_type.rs:163`); we reject it. Every value we
accept is accepted unchanged by Hyperswitch.

**ID types are defined by one macro.** `id_type!` in `src/ids.rs` generates
each identifier type, so no type can skip validation. Chosen over hand-written
copies because Hyperswitch's authentication code alone uses six ID types
(`MerchantId`, `ProfileId`, `OrganizationId`, `TenantId`, `PaymentId`,
`ApiKeyId`). The macro is private to the crate.

**Unverified API key.** `UnverifiedApiKey` accepts 1 to 256 bytes of visible
ASCII. Hyperswitch keys are an environment prefix, `_`, and 64 alphanumeric
characters (`crates/router/src/core/api_keys.rs:59`,
`crates/router/src/consts.rs:53`), so they fit. The type has no `Clone`, no
`PartialEq`, and a redacted `Debug`; the text is reachable only through
`expose_secret`. Its memory is not wiped on drop; doing that needs a
dependency such as `zeroize` and is not yet decided.

**API-key storage lookup.** `ApiKeyStore` in `src/api_key/store.rs` has one
method, `find`, from a fingerprint to `Result<Option<ApiKeyRecord<Identity>>,
Error>`. `Identity` and `Error` are associated types the application picks.
"No such key" is `Ok(None)` and "the lookup failed" is `Err`, so a storage
outage cannot be mistaken for a wrong key; Hyperswitch's lookup has the same
shape and is async (`crates/router/src/db/api_keys.rs:172`). The method is
declared as returning `impl Future + Send` so it works on multi-threaded
runtimes, and implementers write `async fn`. Such a trait cannot be used as
`dyn ApiKeyStore`; callers use generics. `ApiKeyRecord` carries an `Expiry`
enum (`Never`, `At(SystemTime)`) instead of an `Option`, so "never expires"
is written out. Nothing checks expiry yet. Tests run futures with a small
hand-written helper; no async runtime dependency has been added.

**API-key verification.** `verify_api_key` in `src/api_key/verify.rs`
(re-exported as `secure_api::api_key::verify_api_key`) fingerprints the key,
looks up its record, checks expiry against the system clock, and only then
calls `VerifiedCaller::new`. It is the one place in the crate that creates a
caller. Errors are `UnknownKey`, `Expired`, and `Store(E)`; an adapter should
show the first two to the API caller as the same "unauthorized". A key is
expired when now is at or after its expiry time; Hyperswitch treats the exact
instant as still valid (`crates/router/src/services/authentication.rs:752`),
so we are stricter by one instant. The clock is read inside the public
function; a private `verify_api_key_at` takes the time so tests can choose it.
Not covered: checking that the owning account is still active (Hyperswitch
loads the merchant after the key lookup); the application's `ApiKeyStore`
must return no record for such keys.

**Action check.** `src/action.rs`. The application implements
`CallerPermissions` on its identity type: an associated `Action` type and
`permits(&self, &Action) -> bool`. `authorize_action(caller, action)` consumes
a `VerifiedCaller<I>` and returns `AuthorizedCaller<I, Action>` or
`ActionDenied`. `AuthorizedCaller` has private fields and no constructor, so
`authorize_action` is the only way to get one (compile-fail doc test,
`E0451`); the resource check in step 13 should require it as input. The check
is synchronous: whatever it needs (a role's permissions) must be loaded into
the identity during verification. Hyperswitch does the same on the JWT
branch: it loads role info asynchronously, then checks synchronously
(`crates/router/src/services/authentication.rs:3794`,
`crates/router/src/services/authorization.rs:115`), and has no action check
for API keys, which an identity expresses by permitting every action. An
adapter should map `ActionDenied` to "forbidden" (403), as Hyperswitch does.

**Verified caller.** `VerifiedCaller<I>` wraps an identity of type `I`, which
each application defines. It has one private field and a `pub(crate)`
constructor, so only this crate's verification code can create one, whatever
`I` is. Compile-fail doc tests show that outside code can neither call the
constructor nor fill in the field (`E0624`, `E0451`). Chosen over a fixed
shape with neutral names (tenant, sub-scope) because callers differ too much:
Hyperswitch alone has merchant keys, dashboard users with organization and
role, admin keys with no merchant, and connector webhooks. Built in step 9
for the owner to confirm in review.

**Route policy (step 14; replaced by two types in step 18c, see the note
after "The check takes a profile").** `src/route.rs` had `Route<A>` with private
fields and two constructors, `Route::protected(method, path, credential,
action, resource)` and `Route::public(method, path, reason)`. There is no
constructor without a policy, and outside code cannot fill in the fields
(`E0451`, compile-fail doc test). Chosen over a Gears-style type-state
builder: Gears needs type-state because its builder has many optional
settings set in any order; ours has none yet, and a required argument gives
the same compile-time guarantee with far less machinery. Revisit if routes
gain optional settings. `Credential` is `#[non_exhaustive]` so new
authentication methods can add variants without breaking applications.
Known limits: nothing runs the policy yet, so a `Route` is a description
only until step 15; `resource` is a text label that no code checks against
the `ResourceStore` the handler uses; a route accepts one credential kind
until a second method exists; `reason` may be an empty string.

**Running the policy (step 15, signature changed in 18b).**
`authorize_api_key_request(route, profile, presented_key)` in
`src/api_key/authorize.rs` reads the
route's policy, shape-checks and verifies the key, and checks the caller
against the action the route declares. It returns the `AuthorizedCaller`
instead of calling a handler: the adapter passes that value to the handler,
which keeps closures and their generics out of the core. The action checked
is the one in the `Route`, so the declared and the executed action cannot
differ. A public route, or one that does not list `Credential::ApiKey`,
gives `ApiKeyNotAccepted`. Known limits: sending a public route through
this check is caught at request time, not compile time (separate
`ProtectedRoute` and `PublicRoute` types would fix that; decide in the
adapter step); the "does not list API key" branch has no test until a second
credential kind exists; the key text is not trimmed (Hyperswitch trims it,
`crates/router/src/services/authentication.rs:726`); the resource check is
still the handler's job through `load_resource`.

**The check takes a profile (step 18b, 2026-12-09).** The function's generics
went from `<A, F, S>` (action, fingerprinter, store) to `<P, A>` (profile,
action). The caller passes one `&P` where it passed `&F` and `&S`, so the
fingerprinter and the store can no longer come from two different kinds of
caller. The error type is written `<P::Store as ApiKeyStore>::Error`: the
short form `P::Store::Error` is rejected with `E0223 ambiguous associated
type` (checked in a scratch crate on stable 1.100). The body and the six
tests' assertions are unchanged. Not done yet: the `Route` does not say which
profile it expects, so any profile whose identity uses the route's action
type is accepted, including the wrong one. Step 18d closes that.

**Two route types (step 18c, 2026-12-09).** `Route<A>` and `RoutePolicy<A>`
are gone. `src/route.rs` now has:

- `ProtectedRoute<A>`: `new(method, path, credential, action, resource)`,
  private fields, accessors `method`, `path`, `credentials`, `action`,
  `resource`. Same content as the old protected policy, stored flat.
- `PublicRoute`: `new(method, path, kind)`, private fields, accessors
  `method`, `path`, `kind`.
- `PublicRouteKind { HealthCheck, SignUp, SignIn }`, `#[non_exhaustive]`.
  No kind takes free text (owner's decision, 2026-12-09). A `compile_fail`
  doc test uses `PublicRouteKind::Other("...")`, so adding such a variant
  later breaks the test.

`authorize_api_key_request` takes `&ProtectedRoute<A>`. Checked in a scratch
crate that depends on this one by path (stable 1.100; the control case also
on 1.85):

| Attempt | Result |
|---|---|
| `ProtectedRoute` through the check (control) | builds |
| `PublicRoute` through the check | `E0308`, expected `&ProtectedRoute<Action>`, found `&PublicRoute` |
| `PublicRouteKind::Other("internal tool")` | `E0599`, no variant named `Other` |
| A string where the kind goes | `E0308`, expected `PublicRouteKind`, found `&str` |
| `PublicRoute { .. }` or `ProtectedRoute { .. }` written as a literal | `E0451`, fields are private |
| `match` on the kind with no `_` arm, from another crate | `E0004`, a wildcard is necessary |

Consequences and limits:

- The run-time test "a public route gives `ApiKeyNotAccepted`" was deleted:
  that request can no longer be written. Unit tests went from 47 to 46 and
  doc tests from 9 to 10 (all features).
- `ApiKeyRequestError::ApiKeyNotAccepted` is now unreachable: every
  `ProtectedRoute` lists `Credential::ApiKey`, the only credential kind.
  It and `Credential` are removed in 18d, when the profile type says the
  mechanism.
- "A public route cannot go through the check" is verified by hand above
  but not pinned by a test in the crate. It needs a full profile in a doc
  test; it is added in 18d together with the wrong-profile test, which
  needs the same setup.
- The kind is a label, not a check. Nothing stops a developer from marking
  a data route `HealthCheck`. The step-22 listing of public routes by kind
  is what makes that visible to a reviewer.
- The constructors are not `const fn` yet, so routes cannot be `static`
  values. The 18a probe showed `const fn` works; add it when the adapter
  needs it (step 21).
- A `PublicRoute` records no free-text reason any more. The kind is the
  reason.

**Profile scope lives in the application.** Step 7 put a `ProfileScope` enum
in the core; step 9 moved it into the tests of `src/caller.rs` as an example
of an application-defined identity. The findings still apply to the
Hyperswitch adapter: use an enum, not `Option`, so the broad case is written
out by name; an API key is merchant-wide unless the request sends
`X-Profile-Id` (`crates/router/src/services/authentication.rs:766`); the
named profile must be loaded by merchant ID and profile ID together
(`crates/storage_impl/src/business_profile.rs:214`) before it is trusted.

## Layout

```
Cargo.toml               package settings and lint levels
docs/PLAN.md             this file
src/lib.rs               crate root: module list only
src/caller.rs            VerifiedCaller
src/action.rs            CallerPermissions, authorize_action, AuthorizedCaller
src/resource.rs          ResourceStore, load_resource, ResourceAccessError
src/route.rs             ProtectedRoute, PublicRoute, PublicRouteKind, Credential, Method
src/ids.rs               identifier types (see Open questions)
src/test_support.rs      helpers shared by unit tests (test builds only)
src/api_key.rs           child module list and re-exports only
src/api_key/key.rs           UnverifiedApiKey, ApiKeyError
src/api_key/fingerprint.rs   ApiKeyFingerprint, ApiKeyFingerprinter
src/api_key/store.rs         ApiKeyStore, ApiKeyRecord, Expiry
src/api_key/profile.rs       ApiKeyAuthProfile
src/api_key/verify.rs        verify_api_key, ApiKeyVerificationError
src/api_key/authorize.rs     authorize_api_key_request, ApiKeyRequestError
src/api_key/blake3_fingerprint.rs   Blake3Fingerprinter (feature `blake3`)
```

Rules:

- Group by feature, not by kind of code. No `types/` or `helpers/` folders.
- One concept per file, with its unit tests at the bottom.
- A feature with several files is `src/name.rs` plus `src/name/`. The parent
  file holds no logic: it declares private child modules and re-exports
  their public items, so users see one flat path (`secure_api::api_key::X`).
- Each authentication method is its own feature folder (`api_key/`, later
  `jwt/`).
- Planned: `tests/` for public-API tests once a full flow exists; a Cargo
  workspace with a separate adapter crate when the Actix adapter is
  written, so the core never depends on a web framework.

The demo service is a separate repository, `../secure-api-demo`:

```
src/domain.rs    the identity (Merchant), the actions, who may do what
src/storage.rs   in-memory API keys and payments behind the two storage traits
src/routes.rs    every route with its policy
src/auth.rs      hand-written glue between Actix Web and this crate (the adapter replaces it)
src/handlers.rs  the handlers; each protected one calls `authorize` first
src/main.rs      server start-up, route registration, HTTP tests
```

## Project hygiene still to add

- `README.md` and a licence file.
- Continuous integration running format, lint, and tests on current stable
  and on 1.85.0, with and without `--all-features`.
- A `missing_docs` lint so every public item must be documented.

## Evidence from Hyperswitch

Commit `e79dd4c3` (2026-11-26), v1 feature path. Paths are relative to the
Hyperswitch repository.

- Route registration has no security information:
  `crates/router/src/routes/app.rs:1151`.
- The handler picks one of five credential types from request headers:
  `crates/router/src/routes/payments.rs:808`, with the selection helpers in
  `crates/router/src/services/authentication.rs` (lines 6000, 6042, 6152, 6468).
- API-key verification: `authentication.rs:717`. Hash with BLAKE3 keyed
  hashing (`crates/router/src/core/api_keys.rs:78`), look up the `api_keys`
  table in PostgreSQL behind an in-memory and Redis cache
  (`crates/router/src/db/api_keys.rs:172`), check expiry, load the merchant,
  optionally load the profile named by `X-Profile-Id`.
- No action check exists for API keys. `Permission::ProfilePaymentRead` is
  checked only on the JWT branch.
- Resource scope is enforced by the query in
  `crates/router/src/core/payments/helpers.rs:164`.
- `AuthenticationData` has public fields and a public constructor:
  `authentication.rs:72` and `:88`.
- IDs are validated newtypes: ASCII letters, digits, `_`, `-`
  (`crates/common_utils/src/id_type.rs:76`).
- Hyperswitch also forbids `unsafe` workspace-wide (`Cargo.toml:13`).

## Prior art (checked 2026-11-26)

None of these does the whole job; none makes the verified caller unforgeable.
Gears claims were checked in its source (commit `02bfe2f`); the other three
come from research reports that read docs and source through a summarising
fetcher, so re-check exact details before relying on them.

- **Gears** (`constructorfabric/gears-rust`, Apache-2.0, pre-1.0). Closest.
  Its `OperationBuilder` uses type-state so `register` exists only after
  `.authenticated()`, `.anonymous()` or `.platform_authenticated()`
  (`libs/toolkit/src/api/operation_builder.rs:745`, `:1365`, `:2282`).
  Studied for step 14; we took the idea (no registration without a policy)
  but not the type-state builder. Gaps: bound to Axum; route policy covers credentials
  only, not action or resource; `SecurityContext` has a public builder and
  `Deserialize` (`libs/toolkit-security/src/context.rs:22`, `:52`); no
  inbound API-key or webhook verification found.
- **SunLit Security Libraries** (`kerberosmansour/SunLitSecurityLibraries`,
  alpha, one maintainer). Opt-in middleware for Axum and Actix; identity
  struct has public fields; route coverage helper needs a hand-written list.
- **Authkestra** (`Authkestra/authkestra`, pre-1.0). Login and OIDC flows.
  Opt-in extractors; identity has public fields; no API keys or webhooks.
  Complements this crate rather than competing.
- **Ory Oathkeeper** (Go reverse proxy). Per-route rules in YAML, unmatched
  requests get 404. Runs outside the application, so no compile-time
  guarantee and identity arrives as a header or JWT.

## Dependency notes

- `blake3` 1.8.2 (the version Hyperswitch locks) contains `unsafe` in its
  CPU-specific code paths and builds C or assembly by default. Its `pure`
  feature removes the C and assembly, not the `unsafe`. Not yet adopted.
- Fingerprinter options measured 2026-11-27 (step 16, decision pending with
  the owner). Counts are lines containing `unsafe` in each crate's `src/`,
  from a scratch project; they show presence, not an audit.
  - `blake3`: Hyperswitch calls `blake3::keyed_hash(key, bytes)`
    (`crates/router/src/core/api_keys.rs:104`). 1.8.2 builds on Rust 1.84;
    1.8.8 (latest) is edition 2024 and does not. With default features
    off: runtime crates `arrayref` (12), `arrayvec` (52), `cfg-if` (0),
    `constant_time_eq` (2), `blake3` itself (137); build-time `cc`,
    `shlex`, `find-msvc-tools`. None forbids `unsafe`.
  - `hmac` 0.12.1 + `sha2` 0.10.9 (latest 0.13.0 / 0.11.2 need Rust 1.85 /
    1.88): no C build. `hmac`, `digest`, `crypto-common`, `typenum` forbid
    `unsafe`; `sha2` (29, CPU intrinsics), `generic-array` (78),
    `block-buffer` (4), `subtle` (2), `cpufeatures` (9) and `libc` do not.
  - No established option is free of `unsafe` in its dependency graph.
- **Adopted in step 16 (owner approved 2026-11-27):**
  `blake3 = { version = "1.8.2", default-features = false, optional = true }`.
  A default build has no dependencies; the `blake3` feature adds
  `secure_api::api_key::Blake3Fingerprinter`. `Cargo.lock` resolves to
  1.8.8 (`arrayvec`, `cfg-if`, `constant_time_eq` 0.6.2 at run time; `cc`,
  `shlex`, `find-msvc-tools`, `rustversion` at build time). We do not set
  blake3's `pure` feature, because features are merged across a build and
  it would switch off the fast paths for every other user of blake3 in the
  application; the application may set it. The minimum Rust version went
  from 1.84 to 1.85 because blake3 1.8.8 is edition 2024; toolchain 1.85.0
  is installed for that check. The fingerprint is the raw 32 bytes;
  Hyperswitch stores the hex text (`.to_hex()`,
  `crates/router/src/core/api_keys.rs:105`), so its store converts.
  Not done: wiping the secret from memory on drop.

## Comparison with the Haskell framework (2026-12-07)

> Written from a description, before the code was available. The repository
> read on 2026-12-08 differs in several places (no profile, no
> exactly-one-credential rule, not every failure is 401). See the next
> section, which takes precedence where the two disagree.

Colleagues built the same idea for Haskell (Servant/WAI) and shared a design
document and a restated intent: a service only declares authentication per
route and the library does the rest; routes are authenticated by default;
public needs a written reason; a route with neither does not compile; each
guarantee sits at the earliest stage that can see a violation (design,
compile, CI, tests, build, startup, runtime).

Same in both: library-owned closed list of mechanisms (their
`AuthMechanism`, our `Credential`); public with a reason; a non-empty
mechanism list; an unforgeable typed caller (their `AuthenticatedEntity
profile`, our `VerifiedCaller<I>`); the application supplies only the storage
lookup; secrets cannot be printed; a framework-neutral engine with thin
server adapters.

Different, and what is proposed (not yet agreed with the owner):

1. **Who runs the check.** Theirs: the library, before the handler. Ours:
   the handler calls `authorize` itself. Fix: the adapter (step 18).
2. **Profile.** Theirs: one profile per caller type (name, where the caller
   id is, header names, lookup), named in every route. Ours: a route names a
   credential kind but not a caller type; the header name lives in
   application glue. Proposed: add a profile trait and make the route name
   the profile.
3. **Scope.** Theirs: authentication only; every failure is 401. Ours also
   checks action (403) and resource scope (404), and `Route::protected`
   requires an action and a resource. Owner to decide whether authorization
   stays in scope; if it does, authentication should be usable without it.
4. **Mechanisms.** Theirs: HMAC, JWS, JWE around JWS, bearer, mTLS. Ours:
   API key only.
5. **Exactly one credential.** Theirs rejects zero (`NoCredential`) and more
   than one (`AmbiguousCredential`) and never falls back. Ours has one
   mechanism, so the rule is not written yet. Adopt it with the second
   mechanism.
6. **Credential status.** Theirs: the record carries `Active | Revoked` and
   the library decides. Ours: the store must hide revoked keys. Proposed:
   add a status to `ApiKeyRecord`.
7. **Request body.** Theirs captures the exact bytes once for signatures.
   Ours never reads the body. Needed for HMAC and webhooks.
8. **Whole-API compile check.** Servant has the API as one type, so a type
   family can reject an undeclared route. Actix registers routes with
   run-time calls, so Rust cannot do the same. Our equivalent: registration
   only through a function that requires a `Route` (compile), plus a CI
   check that forbids Actix's own registration functions (for example
   clippy's `disallowed_methods`), plus the route inventory.
9. **Later stages not started in ours:** the CI check, tests for tampered /
   stale / revoked / ambiguous requests, a no-bypass build check, and
   startup validation of keys.

Owner's answers (2026-12-08):

- **Scope (3): keep both.** Authentication must be usable on its own, with
  authorization as a second layer. Planned as one library with two kinds of
  protected route, not two libraries (step 19). Hyperswitch does both:
  the JWT branch checks a permission the route names
  (`crates/router/src/routes/payments.rs:895`,
  `crates/router/src/services/authentication.rs:3794`, failure is
  `AccessForbidden`, `crates/router/src/services/authorization.rs:115`);
  the API-key branch has no permission check but does check the merchant
  account type (`check_merchant_access`, `authentication.rs:6491`); the
  resource is scoped by the storage query.
- **Mechanisms (4): one at a time**, each after a study turn (see Steps).
- **Open, assistant's proposals awaiting the owner:** profile (2, step 18);
  exactly one credential (5, step 23); status on the record (6, step 20);
  body captured by the adapter and passed to the core as bytes, only for
  routes whose mechanism signs the body (7, step 25); the whole-API check
  (8, step 22).

Notes for those steps:

- Exactly one credential is stricter than Hyperswitch today, which picks a
  mechanism by which headers are present and prefers one when several are
  (`authentication.rs:5979`, `:6468`). Whether real Hyperswitch clients send
  two credentials is unknown; check before the proof of concept.
- Hyperswitch has no revoked status: revoking removes the key's row
  (`crates/router/src/db/api_keys.rs:117`, and `:285` for the in-memory
  store), so its lookup would always report `Active`.
- Rust has no stable way to add a custom check to `cargo build`. Options for
  step 22, weakest to strongest: clippy's `disallowed_methods` in the
  service's repository (a developer can remove it); the same check in a
  pipeline stage the service team cannot edit; the adapter owning server
  start-up so a route registered elsewhere is never served. Not yet
  verified: that `disallowed_methods` can name every Actix registration
  function.
- Owner's idea (2026-12-08): a `build.rs` in the service that rejects a
  direct Actix dependency. To weigh in step 22: it runs on every
  `cargo build`, which is its strength, but it lives in the service's
  repository and can be deleted; and handlers use Actix types (responses,
  extractors), so "no Actix dependency" only works if the adapter
  re-exports them, which Hyperswitch could not adopt cheaply. Forbidding
  the registration and server-start calls is the narrower rule.

## The Haskell repository as read (2026-12-08)

Source: `/Users/aman.asrani/Documents/secure-servant/secure-servant`, three
commits, all dated 2026-12-08 (latest `43803b3`), work in progress. Read
only; not compiled or run, so every line below is "read in the code", not
"observed running". Paths are relative to that directory.

**It is authentication only.** `SPEC.md:37` (SS-A2): "This library is AuthN
only. Scopes travel in `AuthContext` for a downstream enforcer/PDP; this
library never grants actions." `SPEC.md:333` lists the authorization policy
language as out of scope. In code, the scope and binding helpers
(`checkScopesContained`, `noteBindingMismatch`,
`secure-auth/src/Secure/Auth/Pipeline.hs:119`, `:148`) are defined and
exported but have no caller, and the handler receives only the identity
value. So it does not check action or resource. Ours does both.

How it works:

- **Route declaration** (`secure-servant/src/Secure/Servant/API.hs:77`,
  `:83`): `Auth methods bodyType identityType` or `NoAuth "EXEMPT-id"`.
  Methods are a closed list (`ApiKeyAuth`, `JwsAuth`, `JweJwsAuth`,
  `TokenAuth`, `SignatureAuth`, `PartnerApiKeyAuth`). `Auth` adds the
  identity as a handler argument (`Server/Auth.hs:60`).
- **No profile.** The word does not appear in the repository. The lookup is
  chosen by a typeclass instance on (method, body type, identity type)
  (`secure-auth/src/Secure/Auth/Class.hs:72`, `:91`). Naming the identity
  type in the route fixes the lookup, which is the same idea as our shape C.
- **Order.** The application's instance receives the raw key, finds the row,
  and returns the identity plus "requirements" (stored hash, pepper, expiry,
  status). The library then hashes the presented key (HMAC-SHA-512 with the
  pepper), compares, checks expiry, checks status
  (`Methods/ApiKey.hs:70`-`:87`). The identity exists before verification,
  and the application-side seam has no "not found" answer: the examples
  invent an empty identity and a record built to fail
  (`examples/AppLevel.hs:114`). Ours returns `Option` and builds the
  identity only after verification.
- **Expiry is mandatory.** A record with no expiry is rejected
  (`Pipeline.hs:58`). Ours has `Expiry::Never`.
- **Several mechanisms on one route** (`Class.hs:114`-`:131`): tried in the
  declared order; absent means try the next; present but invalid means stop
  and reject. That is "first one present decides", not "exactly one".
- **Status codes** (`Server/Auth.hs:105`-`:118`): missing, invalid, expired
  are 401; revoked, used up are 403; internal failure is 500. Their own
  `SPEC.md:265`-`:271` says 401 for revoked and used up and 503 for internal
  failure, so document and code disagree today.
- **Compile-time gates** (`Server.hs:59`-`:71`): one entry point
  `serveSecured`; a route under neither `Auth` nor `NoAuth` does not
  compile; every `NoAuth` id must be in an allowlist passed at that call.
- **Bypass check** is a grep script for CI (`tools/auth-coverage-check`).
  It excludes `Enforce/Servant.hs` and looks for `RoutePublic` /
  `PublicAuth`; none of those exist in the code now, so it looks stale.
  It confirms their design also needs a pipeline stage for "nothing is
  served outside the library".
- **Body:** the binding reads the request body and passes bytes and headers
  to the core (`Server/Auth.hs:68`).
- **Specified but not implemented yet:** scope containment, token binding
  and usage counter, issuer / audience checks, replay checks.

**Owner's decision (2026-12-08): the Haskell library is context, not a
target.** It is also unfinished and may be wrong in places. We do not aim to
pass its conformance vectors (`SPEC.md:9`, `conformance/vectors.json`, 27
cases) and we do not copy its choices by default. We read it only to find
ideas that are better than ours.

Ideas worth weighing on their merits: a reviewed exemption id for public
routes in addition to the reason; a status on the record (already step 20).

## Is a profile a good design in general? (asked 2026-12-08)

Yes, as "one named thing the route points at that says where the credential
is, how the stored record is found, and what identity comes out". Reasons
that do not depend on the Haskell library:

- The goal needs it. The library can only "do the rest" from the route if
  the route says which header and which store. Today the route says only
  `Credential::ApiKey`; the demo's `src/auth.rs` picks the header and store.
- Two unrelated systems have the same idea. ASP.NET Core: "An authentication
  scheme is a name that corresponds to an authentication handler [and]
  options for configuring that specific instance of the handler", and
  policies name the scheme to use (learn.microsoft.com,
  aspnet/core/security/authentication, read 2026-12-08). Hyperswitch: each
  route passes an authenticator value (`routes/payments.rs:891`) that
  implements `AuthenticateAndFetch` (`services/authentication.rs:423`).
- The step-18 probe: only the shape where the profile owns its store rejects
  the wrong caller kind at compile time.

Conditions:

1. Configuration only. The profile trait has no "verify" method; the
   library's function stays the only producer of `VerifiedCaller`.
   Hyperswitch's trait is the other form: 65 implementations each write the
   whole check, and the admin-key one compares with `!=`.
2. One small trait per mechanism, not one trait that grows a field for
   every mechanism.

Costs: one more trait with associated types, a type parameter on `Route`,
and a few lines of set-up even for a service with one caller kind. It does
not solve "this route accepts an API key or a JWT" (step 23).

Open: the name. Hyperswitch already uses "profile" for a business profile
(`common_utils/src/id_type/profile.rs`, `Permission::ProfilePaymentRead`).
Proposed instead: `ApiKeyScheme`. Owner to choose.

Owner asked about "auth profile" (2026-12-08). Checked: Hyperswitch already
uses that phrase for the business profile that authentication established:
`JWTAuthProfileFromRoute` (28 uses), `auth_profile_id_list` (20),
`auth_profile_id`, `auth_profile` (counts from a grep over `crates/`). So
`AuthProfile` collides there more directly than `ApiKeyProfile` does. In a
service without business profiles the name is fine. Also, one trait called
`AuthProfile` for every mechanism conflicts with condition 2; a
per-mechanism name is needed either way.

Shape: C is taken as chosen (2026-12-08). A and B failed the wrong-caller
test and no reason for either remains; the owner can still object.

Owner chose the name `ApiKeyAuthProfile` (2026-12-08), knowing the
Hyperswitch clash. Added in `src/api_key/profile.rs`. Notes for 18a and
later:

- `NAME` and `HEADER` are associated constants, not methods, so a route
  listing can read them without building a profile (which would need a
  database connection). Cost: a header name read from configuration at
  start-up is not possible; change to a method if an adopter needs that.
- `HEADER` is plain text and is not checked to be a legal header name. The
  adapter should check it at start-up. "Header plus format" (Hyperswitch's
  admin key inside `Authorization`) is not covered yet.
- No `Send`/`Sync` bounds on the trait yet; add them when the adapter's
  async runtime requires them.
- Not yet pinned by a test in this crate: a profile whose store has a
  different identity type fails to compile (seen in the scratch probe as
  `E0271`). Add a `compile_fail` doc test with the first public function
  that takes a profile (18a).

## Why a profile (discussed 2026-12-08, before step 18)

A profile replaces the route's `Credential::ApiKey` argument; the action
argument stays. Three things the route does not say today, and that the
demo's hand-written `auth.rs` supplies instead: which header holds the
credential, which store looks it up, and which identity type comes out.
The adapter can only "do the rest" if one declared thing holds those.

Hyperswitch evidence (`crates/router/src/services/authentication.rs`):

- It has no type for a kind of caller. It has about 35 authenticator
  structs named after the credential (`ApiKeyAuth` `:435`, `JWTAuth`,
  `AdminApiAuth` `:1717`, `PublishableKeyAuth` `:3298`, and variants such
  as `JWTAuthMerchantFromRoute` `:4107`). Each one implies a caller kind:
  merchant server, dashboard user, operator, client SDK.
- Same header, different caller: `ApiKeyAuth` and `PublishableKeyAuth`
  both read `api-key` (`:6370`, `:3332`) but use different lookups. So a
  credential kind alone cannot pick the lookup.
- Correction: the admin key is not in the `api-key` header. It is read
  from the `Authorization` header (`:2256`-`:2259`), whose value is split
  on commas to find a part starting with `admin-api-key=`, and compared
  with a configured value (`:1749`-`:1766`). A bare header name cannot
  describe that; a profile needs "header plus format" eventually.
- `JWTAuth` alone has five implementations returning different data
  shapes. Risk for our design: if every such variation became a profile,
  we would copy the sprawl. Intended rule: one profile per caller kind;
  variations belong to the route or the resource check. Unproven until
  the Hyperswitch proof of concept.

- `AuthenticationType` (`:144`, 18 variants such as `ApiKey`,
  `MerchantJwt`, `PublishableKey`, `AdminApiKey`, `NoAuth`) is the record
  of how a request was authenticated. Each authenticator returns one
  after it succeeds, and `server_wrap` writes it to the API event log and
  takes the merchant id from it for tracing
  (`crates/router/src/services/api.rs:256`-`:263`, `:387`). It is an
  output, not a declaration: no route names one. It is the closest thing
  Hyperswitch has to a list of caller kinds, and 18 variants against about
  35 authenticator structs supports "fewer caller kinds than
  authenticators". In our design a profile's name would feed the same log.

Form: a plain trait implemented by hand, no macro (a handful of short
implementations; a macro can be added later if the repetition is real).
Trait versus a plain struct value is the question for step 18.

Owner asked (2026-12-08) whether a macro should write the implementation.
Answer given: a macro cannot know the facts (identity type, header,
lookup), so the service writes them either way and a macro would save
about two lines per profile. Macros pay off where code repeats many times
or can be derived from code already written, as with our own `id_type!`.
The place that may qualify is route registration (hundreds of lines in
Hyperswitch), for example an attribute on the handler; decide that in the
adapter step. A macro added later would generate the same trait
implementation, so starting with the trait closes no door.

## Profile shape (step 18 design turn, 2026-12-08, awaiting the owner's choice)

Three shapes were tried in a scratch crate outside the repository
(depending on `secure-api` by path). Nothing is in the library yet.

- **A, a plain struct value**: `ApiKeyProfile<F, S> { name, header,
  fingerprinter, store }`, no trait.
- **B, a trait that only describes**: associated types `Identity` and
  `Store`, constants `NAME` and `HEADER`, implemented on an empty struct.
  The fingerprinter and store values are passed on every call.
- **C, a trait implemented by the struct that owns the parts**: the same
  types and constants plus `Fingerprinter`, and two methods,
  `fingerprinter(&self)` and `store(&self)`.

Verified by compiling and running the probe:

| Check | A | B | C |
|---|---|---|---|
| Normal request returns the caller | yes | yes | yes |
| Wrong store of a different type is rejected | n/a | `E0308` | `E0308` |
| Profile whose `Identity` differs from its store's is rejected | n/a | `E0271` | same bound |
| Two caller kinds sharing one store type: the wrong one on a route is rejected | no, compiles and passes | no, compiles and passes | `E0308` |
| Profile built per request from per-request state | not tried | n/a | works |

The fourth row decides it. Hyperswitch has that case: secret keys and
publishable keys are both read from `api-key` and both yield a merchant.
In A two profiles are two values of one type. In B the route names the
profile but the store value arrives separately, so nothing ties them.
In C the profile type owns its store, so naming the type on the route
fixes the lookup.

Verified facts that bear on the choice:

- Hyperswitch builds a `SessionState` per request from the `x-tenant-id`
  header before authenticating, and the authenticator uses that state's
  store (`crates/router/src/services/api.rs:201`-`:239`,
  `services/authentication.rs:715`-`:800`). So the key store is per
  request there. `SessionState` is `Clone` (`routes/app.rs:132`).
- Actix Web keeps application data in a map keyed by type, and adding a
  second value of the same type replaces the first
  (`actix-http-3.22.1/src/extensions.rs:35`, `:59`;
  `actix-web-4.20.0/src/app.rs:121`). An adapter for shape B would look
  the store up by its type, so two profiles sharing a store type would
  collide silently. For C it looks up the profile type, which is unique.

Recommendation given: shape C. Costs stated: about ten lines per profile
instead of five; the route type gains a profile type parameter (designed
in the next sub-step, including what a public route uses); how Hyperswitch
supplies a per-request profile to an adapter is unproven until the proof
of concept. Planned later, not now: a base `Profile` trait (`Identity`,
`NAME`) shared by all mechanisms once JWT exists; a credential-location
type richer than `HEADER`.

## Route shape (step 18a design turn, 2026-12-09, option 2 chosen)

Question: once a protected route names a profile type, what does a public
route put in that slot?

Probed in a scratch crate (not in the repository) against the real
`ApiKeyAuthProfile`, `verify_api_key` and `authorize_action`, on stable and
on 1.85.

- **Option 1, one type with placeholders.** `Route<P, A>`; a public route is
  `Route<NoProfile, NoAction>`; an enum inside still says public or
  protected.
- **Option 2, two types.** `PublicRoute` and `ProtectedRoute<P, A>`.

| Case | Option 1 | Option 2 |
|---|---|---|
| Right profile, right key | `Ok("merchant_a")` | same |
| Right profile, wrong key | `Err("rejected")` | same |
| Wrong profile passed to the route | `E0308`, expected `&MerchantKeys`, found `&AdminKeys` | same |
| Public route sent through the check | `E0277`, `NoProfile` does not implement `ApiKeyAuthProfile` | `E0308`, expected `&ProtectedRoute<..>`, found `&PublicRoute` |
| Route declared as a `static` with a `const fn` constructor | works | works |

Both give the compile-time guarantees. Differences:

- Option 1 needs two placeholder types in every public route's type, and
  the check still has to handle "this route is public" at run time, a case
  its type already rules out.
- Option 2 has no placeholders and no such case, so
  `ApiKeyRequestError::ApiKeyNotAccepted` can be removed.
- Neither can put all routes in one `Vec`: `Route<MerchantKeys, _>` and
  `Route<AdminKeys, _>` are different types too. A route listing needs a
  separate plain description type in either option (step 22).
- A handler for a protected route receives an `AuthorizedCaller` and a
  handler for a public route does not, so the adapter needs two
  registration functions in either option.

Same in both:

- The route holds the profile's type, not a profile value, because
  Hyperswitch builds its per-tenant state per request
  (`services/api.rs:201`-`:239`) while routes are declared at start-up. The
  value is passed to the check.
- The `Credential::ApiKey` argument goes: the profile trait already says
  the mechanism. How a route says "API key or JWT" is step 23 and has not
  been probed; a combined profile type is the expected direction.

Owner's idea (2026-12-09): products have no public route except the health
check, so provide a ready-made health-check profile and action instead of a
public route. Checked against Hyperswitch: besides `health`
(`routes/health.rs:16`, no authentication call at all) at least 17 handlers
pass `auth::NoAuth`: sign-up, sign-in, forgot password, SSO, e-mail
verification (`routes/user.rs`), OIDC discovery and JWKS (`routes/oidc.rs`),
one incoming webhook, the theme version, the feature matrix, and the deep
health check. So a general public route is needed. Against a "no caller"
profile: it would have to produce a `VerifiedCaller` without verifying
anything, and a profile is per caller kind while the reason is per route.
Kept from the idea: a possible `PublicRoute::health_check(path)` shortcut,
and an allowlist of public routes checked in the pipeline (step 22), so a
new public route fails until someone reviews it.

Owner's follow-up (2026-12-09): incoming webhooks should be authenticated,
not public. Correct, and Hyperswitch does check them, but inside the
handler's logic, not in the route's declaration:

- `receive_network_token_requestor_incoming_webhook` declares `auth::NoAuth`
  (`routes/webhooks.rs:190`); the core then compares the `Authorization`
  header with a configured secret using `==`
  (`core/webhooks/network_tokenization_incoming.rs:212`-`:219`).
- Connector webhooks declare `MerchantIdAuth` (`routes/webhooks.rs:40`),
  which loads the merchant named in the URL and checks no secret
  (`services/authentication.rs:2469`). The connector's signature is
  verified later in `core/webhooks/incoming.rs`. If it fails and the
  connector does not make verification mandatory, the webhook is still
  processed under a rate limit (`incoming.rs:558`-`:577`).

So with this library a webhook is a protected route with its own profile
(shared-secret header now; HMAC signature in step 25), not a `PublicRoute`.
Public stays for routes that cannot have a credential: health, sign-in,
sign-up, password reset, OIDC discovery and JWKS. Not modelled yet:
"verification optional, accept under a rate limit"; decide before the
Hyperswitch proof of concept.

Owner's question (2026-12-09): sign-in takes an id and password, so why is
it public? In Hyperswitch `user_signin` declares `auth::NoAuth`
(`routes/user.rs:112`-`:130`); the body is `{ email, password }`
(`api_models/src/user.rs:27`); the core limits attempts, finds the user and
checks the password, then returns a token (`core/user.rs:282`). So "public"
here means "the library checks no credential before the handler", not "no
check anywhere". Sign-in is where the credential is issued. A password
mechanism (a password profile making sign-in a protected route) is possible
later but is a login system: password hashing, attempt limits, two-factor
steps, issuing tokens. Proposed: out of scope for now, owner to confirm.

Owner's decisions (2026-12-09):

- Public routes carry a kind from a list the library defines, instead of
  only free text. Start: `HealthCheck`, `SignUp`, `SignIn`, marked `#[non_exhaustive]` so
  kinds can be added without breaking adopters. The
  kind is a label, not a check: the library cannot tell that a route marked
  `HealthCheck` is one. Its value is in step 22, where the pipeline can
  allow some kinds automatically and require review for the rest.
- Sign-in gets a password profile after the main steps (step 29). Until
  then it is a public route of kind `SignIn`.
- **No `Other` kind (owner, 2026-12-09).** A free-text escape makes any
  route public for the price of a sentence, which works against the goal.
  The list is closed: `HealthCheck`, `SignUp`, `SignIn` to start. A service
  that needs another kind gets it added to this library, so a new kind of
  public route is a reviewed change here. This replaces "public with a
  written reason" in the goal: the kind is the reason. Costs accepted:
  Hyperswitch has public routes outside these three (OIDC discovery, JWKS,
  password reset, e-mail verification, feature matrix, theme version), so
  kinds must be added before the proof of concept; name them as general
  categories, not as one product's routes. Risk to watch: with no escape, a
  developer may pick the nearest wrong kind; the step-22 listing of every
  public route with its kind is what lets a reviewer catch that.
- This builds on option 2, which is taken as chosen.

Recommendation: option 2. Cost: `Route<A>` and `RoutePolicy<A>` in
`src/route.rs` are replaced, and their tests and doc tests are rewritten.
How step 19 (authentication-only routes) fits is not designed yet.

## Adapter shape (discussed 2026-12-08, proposed)

The owner wants adoption to change as little as possible in a large
service, and suggested declaring the policy in place, on the registration
line, together with the handler. Agreed as the direction for step 21: one
registration call takes method, path, policy and handler. That removes the
demo's separate `Routes` struct and `configure` function, and the risk that
a route is paired with the wrong handler.

Hyperswitch evidence for the size of a migration:

- Registration is `web::resource(path).route(web::get().to(handler))` inside
  `web::scope` blocks, so paths are relative to a scope
  (`crates/router/src/routes/app.rs:1151`). That file has 464
  `web::resource(` calls and 519 `.route(web::` lines.
- Authentication is chosen inside each handler: the handler passes an
  authenticator value (with the permission inside it, for JWT) to
  `api::server_wrap`, which calls `authenticate_and_fetch` and then the
  handler's closure (`crates/router/src/services/api.rs:257`, `:420`;
  `crates/router/src/routes/payments.rs:856`). There are 503 `server_wrap(`
  calls under `crates/router/src/routes`. A public route passes
  `&auth::NoAuth` with no reason (`crates/router/src/routes/health.rs:38`).

So each migrated route needs two edits: its registration line, and its
handler, which must take the caller from the library instead of passing an
authenticator to `server_wrap`. Routes can move one at a time.

Not yet worked out: how the registration call checks at compile time that
the handler accepts the caller type the policy produces; how relative paths
inside a scope reach the route inventory. The adapter owning server
start-up (the Haskell `secureServe`) fits a new service but would be a large
change to Hyperswitch, so it is optional, not the main mechanism.

## Open questions

- **What happens to `src/ids.rs`.** `MerchantId`, `PaymentId`, and
  `ProfileId` are Hyperswitch vocabulary and the core no longer uses them
  outside tests. Options: move them to the Hyperswitch adapter, and export
  `id_type!` so applications can define their own validated IDs.
- **How a new authentication method is added (proposed).** Each method is
  its own module with an unverified credential type, a verify function, and
  the traits the application must supply. Every method ends in the same
  verified-caller type, so action checks, resource checks, and route
  policies do not change when a method is added. A shared trait over all
  methods is deferred until a second method exists (the route policy needs
  it to say "API key or JWT").
- **Lookup by fingerprint assumes a repeatable hash.** `ApiKeyStore::find`
  takes only the fingerprint, so the same key must always hash to the same
  value (true for Hyperswitch's keyed BLAKE3). A service that stores a
  salted hash per key (bcrypt, Argon2) cannot search by it; it needs a key
  id inside the key, a lookup by that id, and then a comparison. Not built;
  add a second lookup shape when an adopter needs it. The Haskell design
  looks up by key id (`CredentialKey`), so decide this with the profile.
- The SQL behind the scoped payment lookup.
- What `server_wrap` does between authentication and the handler closure.
- The JWT, publishable-key, SDK, and internal branches beyond which
  authenticator is selected.
- The v2 code path for this route.
- Whether the full `router` crate builds on this machine (only `common_enums`
  has been checked).
- Hyperswitch has `new_unchecked` constructors that skip ID validation
  (for example `PaymentId::get_irrelevant_id`). Whether any such value can
  reach our adapter is not yet checked.
