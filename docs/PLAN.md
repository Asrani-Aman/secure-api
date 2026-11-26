# secure-api plan

This file is the project's memory. It records the goal, the decisions made so
far with their evidence, and what is still unknown. Update it at the end of
every step.

## Goal

A reusable Rust framework for API authentication and authorization. The core
is independent of any web framework. Hyperswitch is the first target, joined
through an Actix Web adapter.

Every exposed route must declare who can call it, what proof it requires, what
action it permits, and which resources the caller can access. Public routes
declare that explicitly. A request that fails a required check stops before
the protected operation runs.

## Where each guarantee comes from

| When | Guarantee |
|---|---|
| Compile time | The route-registration API requires a security policy. |
| Request time | The framework verifies credentials and produces a trusted caller identity. The application checks the action and the resource against it. |
| Release time | Route inventory and tests verify coverage. Deployment checks verify TLS on every covered hop. |

## Working rules

- One small step per turn. Explain every line, run the smallest check, stop.
- `unsafe_code = "forbid"` on all first-party targets.
- Add a dependency only when the current step needs it, with its `unsafe`
  status investigated first.
- Separate what is verified, what is proposed, and what is unknown.

## First milestone

Proof of concept on Hyperswitch `GET /payments/{payment_id}` (v1 code path),
merchant API-key branch first. Three decisions to trace:

1. Is the API key valid, and which merchant does it identify?
2. Can that caller read payments?
3. Is this payment within the caller's merchant and profile scope?

Then add dashboard JWT to the same operation. Later: scoped checkout
credentials, connector webhooks, admin and internal callers, and explicit
policies for sign-in, callbacks, and public routes.

## Steps

| # | Step | Status |
|---|---|---|
| 1 | Create the crate; forbid `unsafe` in lib, tests, examples | Done |
| 2 | Research how Hyperswitch authenticates `GET /payments/{payment_id}` | Done |
| 3 | Upgrade toolchain; add this plan; declare minimum Rust version; first commit | Done |
| 4 | `MerchantId` and `PaymentId` as distinct validated types | Done |
| 5 | To be chosen: the unverified API key and verified caller types | Next |

## Decisions

**Toolchain.** Develop on current stable (1.100.0 on 2026-11-26). Declare
`rust-version = "1.84"` and edition 2021, and check with `cargo +1.84.0` so the
claim stays tested. Hyperswitch needs at least 1.94.1 (`Cargo.toml:5` in its
workspace), which only constrains whoever builds Hyperswitch.

**Split of responsibility (proposed).** The framework owns the sequence
(extract credential, verify, produce caller, check action, check resource),
the verified-caller type with a private constructor, and generic verification
logic. The application supplies data lookups through a trait. The framework
must trust those lookups; only tests can check them.

**API-key fingerprint (proposed).** A small trait turns a submitted key into
its stored fingerprint. BLAKE3 keyed hashing is implemented first because
Hyperswitch's `api_keys` table already stores BLAKE3 hashes. Other algorithms
are added only when a real target needs them.

**Resource check (proposed).** Keep it a scoped lookup by payment, merchant,
and profile that returns "not found" outside the scope, as Hyperswitch does.
The framework's job is to make the lookup impossible without a verified
merchant ID.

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

## Dependency notes

- `blake3` 1.8.2 (the version Hyperswitch locks) contains `unsafe` in its
  CPU-specific code paths and builds C or assembly by default. Its `pure`
  feature removes the C and assembly, not the `unsafe`. Not yet adopted.

## Open questions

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
