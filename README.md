# secure-api

**API authentication and authorization for Rust services, checked by the compiler.**

![Rust 1.85+](https://img.shields.io/badge/rust-1.85%2B-orange)
![unsafe forbidden](https://img.shields.io/badge/unsafe-forbidden-success)
![dependencies: none by default](https://img.shields.io/badge/dependencies-none%20by%20default-blue)
![status: early development](https://img.shields.io/badge/status-early%20development-yellow)

Each route declares its policy: who may call it and what they may do. The
library runs the checks in a fixed order and hands the handler a value that
proves the checks passed. Code that skips a check does not compile.

> [!WARNING]
> Early development. API keys work end to end in the core library. The
> Actix Web adapter serves all three kinds of route. The other credential
> types are not built yet. See [Status](#status).

## Contents

- [The idea](#the-idea)
- [Who writes what](#who-writes-what)
- [Three kinds of route](#three-kinds-of-route)
- [Quick start](#quick-start)
- [With Actix Web](#with-actix-web)
- [What the compiler rejects](#what-the-compiler-rejects)
- [Errors](#errors)
- [Status](#status)
- [Safety rules](#safety-rules)
- [Development](#development)

## The idea

A request passes through a chain of checks. Each check that passes returns a
new type, and the next check accepts only that type.

```mermaid
flowchart LR
    A["Header text"] -->|"shape check"| B["UnverifiedApiKey"]
    B -->|"lookup, status, expiry"| C["VerifiedCaller"]
    C -->|"action check"| D["AuthorizedCaller"]
    D -->|"scope check"| E["Resource"]
```

| Value | What it proves | Where it comes from |
|---|---|---|
| `UnverifiedApiKey` | The text has an acceptable shape. Nothing more. | `UnverifiedApiKey::parse` |
| `VerifiedCaller<I>` | The key is known, active and not expired. | `verify_api_key` only |
| `AuthorizedCaller<I, A>` | That caller may perform action `A`. | `authorize_action` only |
| Your resource | It belongs to that caller. | `load_resource` only |

These values have private fields and no public constructor. A handler that
takes an `AuthorizedCaller` as an argument cannot be called before the checks
have passed, because there is no other way to get one.

## Who writes what

The library cannot know your database or your permission rules. You supply
those as small trait implementations. The library decides when to call them
and what the answers mean.

| You write | The library does |
|---|---|
| `ApiKeyFingerprinter`: how a key is hashed (or use the built-in BLAKE3 one) | Checks the key's shape before anything else |
| `ApiKeyStore::find`: the database query for one key | Calls `find`, then rejects unknown, revoked and expired keys |
| `CallerPermissions::permits`: may this caller perform this action? | Calls it after authentication, never before |
| `ResourceStore`: load a resource for a caller | Loads it only for an authorized caller, then re-checks its owner |
| `ApiKeyAuthProfile`: groups the hasher and the store for one kind of caller | Runs the same sequence for every route |

## Three kinds of route

| Route type | The route declares | Check | The handler gets | Added to Actix Web with |
|---|---|---|---|---|
| `AuthorizedRoute<P, A>` | A profile, an action and a resource | `authorize_api_key_request` | `AuthorizedCaller` | `Routes::authorized` |
| `AuthenticatedRoute<P>` | A profile only: any caller of that kind | `authenticate_api_key_request` | `VerifiedCaller` | `Routes::authenticated` |
| `PublicRoute` | A kind: `HealthCheck`, `SignUp` or `SignIn` | None | Nothing | `Routes::public` |

`P` is the profile: the kind of caller the route accepts, for example
merchants or administrators. A public route must name its kind from that
fixed list. There is no "other".

## Quick start

The crate is not on crates.io. Depend on the repository:

```toml
[dependencies]
secure-api = { git = "https://github.com/Asrani-Aman/secure-api", features = ["blake3"] }
```

<details>
<summary>Imports used by the steps below</summary>

```rust
use std::collections::HashMap;

use secure_api::action::CallerPermissions;
use secure_api::api_key::{
    authorize_api_key_request, ApiKeyAuthProfile, ApiKeyAuthorizationError, ApiKeyFingerprint,
    ApiKeyRecord, ApiKeyStore, Blake3Fingerprinter, Expiry,
};
use secure_api::credential::CredentialStatus;
use secure_api::route::{AuthorizedRoute, Method};
```

</details>

**1. Say who your callers are and what they may do.**

```rust
#[derive(Clone)]
enum Action {
    ReadPayment,
    RefundPayment,
}

struct Merchant {
    id: String,
    can_refund: bool,
}

impl CallerPermissions for Merchant {
    type Action = Action;

    fn permits(&self, action: &Action) -> bool {
        match action {
            Action::ReadPayment => true,
            Action::RefundPayment => self.can_refund,
        }
    }
}
```

**2. Tell the library how to find a key.** The store receives a fingerprint
(a hash), never the key itself. This one is an in-memory map; a real service
runs a database query here.

```rust
struct KeyTable {
    merchant_ids_by_fingerprint: HashMap<Vec<u8>, String>,
}

impl ApiKeyStore for KeyTable {
    type Identity = Merchant;
    type Error = String;

    async fn find(
        &self,
        fingerprint: &ApiKeyFingerprint,
    ) -> Result<Option<ApiKeyRecord<Merchant>>, String> {
        let found = self.merchant_ids_by_fingerprint.get(fingerprint.as_bytes());

        Ok(found.map(|merchant_id| ApiKeyRecord {
            identity: Merchant {
                id: merchant_id.clone(),
                can_refund: false,
            },
            expiry: Expiry::Never,
            status: CredentialStatus::Active,
        }))
    }
}
```

**3. Group the hasher and the store in a profile.** One profile per kind of
caller.

```rust
struct MerchantKeys {
    hasher: Blake3Fingerprinter,
    table: KeyTable,
}

impl ApiKeyAuthProfile for MerchantKeys {
    type Identity = Merchant;
    type Fingerprinter = Blake3Fingerprinter;
    type Store = KeyTable;

    const NAME: &'static str = "merchant";
    const HEADER: &'static str = "api-key";

    fn fingerprinter(&self) -> &Blake3Fingerprinter {
        &self.hasher
    }

    fn store(&self) -> &KeyTable {
        &self.table
    }
}
```

**4. Declare each route's policy.** The route's type names the profile it
accepts.

```rust
fn read_payment_route() -> AuthorizedRoute<MerchantKeys, Action> {
    AuthorizedRoute::new(
        Method::Get,
        "/payments/{payment_id}",
        Action::ReadPayment,
        "payment",
    )
}

fn refund_payment_route() -> AuthorizedRoute<MerchantKeys, Action> {
    AuthorizedRoute::new(
        Method::Post,
        "/payments/{payment_id}/refund",
        Action::RefundPayment,
        "payment",
    )
}
```

**5. Check the request before the handler's work.** This is the check
called by hand, for a service on any web framework. With Actix Web the
adapter calls it for you: see [With Actix Web](#with-actix-web).

```rust
async fn read_payment(
    keys: &MerchantKeys,
    api_key_header: Option<&str>,
) -> Result<String, ApiKeyAuthorizationError<String>> {
    let caller = authorize_api_key_request(&read_payment_route(), keys, api_key_header).await?;

    // Reached only with a valid key whose merchant may read payments.
    let merchant = caller.caller().identity();
    Ok(format!("payments of {}", merchant.id))
}
```

With these five pieces:

| Request | Result |
|---|---|
| A stored key, on the read route | The handler runs |
| No `api-key` header | `MissingKey` |
| A key that is not stored | `UnknownKey` |
| A stored key, on the refund route | `ActionDenied` |

## With Actix Web

The adapter crate, `secure-api-actix`, serves each route where its
declaration says and runs the check before the handler. Add it next to the
core crate:

```toml
[dependencies]
actix-web = "4"
secure-api-actix = { git = "https://github.com/Asrani-Aman/secure-api" }
```

Steps 1 to 4 of the quick start stay as they are. Step 5 goes away: a
handler does not call the check. It takes the proof of the check as its
first argument, then one Actix Web extractor (`()` for none, a tuple for
several).

```rust
use actix_web::{web, App};
use secure_api::action::AuthorizedCaller;
use secure_api::route::{PublicRoute, PublicRouteKind};
use secure_api_actix::Routes;

async fn health() -> &'static str {
    "ok"
}

async fn read_payment(
    caller: AuthorizedCaller<Merchant, Action>,
    payment_id: web::Path<String>,
) -> String {
    // Reached only with a valid key whose merchant may read payments.
    let merchant = caller.caller().identity();
    format!("payment {payment_id} of {}", merchant.id)
}

async fn refund_payment(
    _caller: AuthorizedCaller<Merchant, Action>,
    payment_id: web::Path<String>,
) -> String {
    format!("refunded payment {payment_id}")
}

fn health_route() -> PublicRoute {
    PublicRoute::new(Method::Get, "/health", PublicRouteKind::HealthCheck)
}

fn routes(merchant_keys: web::Data<MerchantKeys>) -> Routes {
    Routes::new()
        .public(health_route(), health)
        .authorized(read_payment_route(), merchant_keys.clone(), read_payment)
        .authorized(refund_payment_route(), merchant_keys, refund_payment)
}
```

`web::Data` is Actix Web's shared pointer. Build the profile once, with
`web::Data::new(MerchantKeys { hasher, table })`, and hand the routes to
the application:

```rust
App::new().configure(|config| routes(merchant_keys.clone()).register(config))
```

| Request | Answer |
|---|---|
| `GET /health` | 200 |
| `GET /payments/42` with a stored key | 200, from `read_payment` |
| `GET /payments/42` with no key, or a key that is not stored | 401 |
| `POST /payments/42/refund` with a stored key | 403 |
| `DELETE /payments/42` | 405 |
| `GET /orders` | 404 |

The 401 and 403 answers have no body, and the handler's arguments are not
read before the check has passed.

## What the compiler rejects

Each line below is a compile error, not a run-time failure.

| Mistake | Why it cannot compile |
|---|---|
| Building a `VerifiedCaller` or an `AuthorizedCaller` by hand | Their fields and constructors are private |
| Checking a route with a different profile from the one it declares | The route's type and the profile's type must match |
| Sending an `AuthorizedRoute` through the authentication-only check | That would skip its action check |
| Sending an `AuthenticatedRoute` or a `PublicRoute` through the authorization check | They declare no action to check |
| A public route with a made-up kind | The kinds are a fixed list |
| A profile whose store returns a different identity type | The trait requires the two to agree |
| Adding a route to `Routes` with a value of a different profile | The route's type and the value's type must match |
| Adding a route to `Routes` whose profile type is not a profile | Both methods require `ApiKeyAuthProfile` |
| Adding an `AuthorizedRoute` with `Routes::authenticated` | That would serve it without its action check |
| A key record with no `status` | Every field of the record is required |

All but the last are pinned by `compile_fail` tests in this repository. The
last is how Rust treats any struct with a missing field.

## Errors

Suggested HTTP answers. The names differ so that your logs can tell the
cases apart. Tell the caller no more than the status code.

| Error | Meaning | Answer |
|---|---|---|
| `MissingKey` | The request carried no key | 401 |
| `MalformedKey` | Empty, longer than 256 bytes, or not visible ASCII | 401 |
| `UnknownKey` | No stored key has this fingerprint | 401 |
| `Revoked` | The store reports the key as revoked | 401 |
| `Expired` | The key's expiry time has been reached | 401 |
| `ActionDenied` | Valid key, but the caller may not perform the action | 403 |
| `NotFound`, `OutOfScope` | The resource is absent, or belongs to someone else | 404 |
| `Store(error)` | Your database lookup failed | 500 |

## Status

| Part | State |
|---|---|
| API key: shape check, fingerprint, lookup, status, expiry | Done |
| Action check and resource scope check | Done |
| Profiles and the three route types | Done |
| Actix Web adapter (`secure-api-actix`): `Routes` collects public routes with their handlers and registers them; a known path with an undeclared method answers 405 | Done |
| Actix Web adapter: `Routes::authenticated` checks the API key before the handler runs and gives the handler a `VerifiedCaller` | Done |
| Actix Web adapter: `Routes::authorized` also checks the route's action before the handler runs and gives the handler an `AuthorizedCaller` | Done |
| Route listing and start-up validation | Planned |
| Signed tokens (JWT), HMAC signatures, encrypted tokens (JWE), mutual TLS | Planned |
| Password sign-in | Planned |

The full plan, with the reason for each design decision, is in
[`docs/PLAN.md`](docs/PLAN.md).

## Safety rules

- **No `unsafe` in this repository's code.** `unsafe_code = "forbid"` is set
  once for the workspace and applies to every target, tests included.
- **The core crate has no dependencies by default.**
- **One optional feature, `blake3`.** It adds `Blake3Fingerprinter`, a keyed
  hash for API keys. The `blake3` crate uses `unsafe` internally; this crate
  still has none of its own.
- **The Actix Web adapter is a separate crate.** Only it depends on
  `actix-web` (default features off). `actix-web` and most of the crates it
  builds on use `unsafe` internally; the adapter's own code has none.
- **No async runtime.** The lookups are `async`, and the crate works with
  whichever runtime your service already uses.
- **Minimum Rust version: 1.85.**

## Development

```sh
cargo fmt --check
cargo test --all-features
cargo +1.85.0 test --all-features
cargo clippy --all-features --all-targets
cargo doc --no-deps --all-features --open
```

```
Cargo.toml          workspace: member list, shared settings, the unsafe ban
crates/secure-api/  the core library
  src/api_key/        API-key authentication: key, fingerprint, store, profile, checks
  src/credential.rs   CredentialStatus, shared by every credential type
  src/caller.rs       VerifiedCaller
  src/action.rs       CallerPermissions, AuthorizedCaller
  src/resource.rs     ResourceStore, load_resource
  src/route.rs        AuthorizedRoute, AuthenticatedRoute, PublicRoute
crates/secure-api-actix/  the Actix Web adapter
  src/routes.rs       Routes: collects routes, registers one Actix resource per path
  src/public.rs       Routes::public
  src/authenticated.rs  Routes::authenticated
  src/authorized.rs     Routes::authorized
  src/compile_fail_tests.rs  no code: tests for what must not compile
  src/api_key_header.rs reads the key header of a request
  src/method.rs       core Method to Actix Method
docs/PLAN.md        goal, decisions, progress, next steps
```

## Licence

No licence has been chosen yet.
