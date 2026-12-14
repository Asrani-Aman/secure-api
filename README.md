# secure-api

**API authentication and authorization for Rust services, checked by the compiler.**

![Rust 1.88+](https://img.shields.io/badge/rust-1.88%2B-orange)
![unsafe forbidden](https://img.shields.io/badge/unsafe-forbidden-success)
![dependencies: none by default](https://img.shields.io/badge/dependencies-none%20by%20default-blue)
![status: early development](https://img.shields.io/badge/status-early%20development-yellow)

Each route declares its policy: who may call it and what they may do. The
library runs the checks in a fixed order and hands the handler a value that
proves the checks passed. Code that skips a check does not compile.

> [!WARNING]
> Early development. API keys work end to end in the core library. The
> Actix Web adapter serves all four kinds of route. Signed tokens (HS256)
> work behind the `jwt` feature. The other credential types are not built
> yet. See [Status](#status).

## Contents

- [The idea](#the-idea)
- [Who writes what](#who-writes-what)
- [Four kinds of route](#four-kinds-of-route)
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
| For signed tokens, `JwtCallerStore::find` (the lookup from a token's claims to a caller) and a `JwtAuthProfile` | Checks the algorithm, the signature and the expiry time, then calls `find`, then rejects unknown and revoked callers |

## Four kinds of route

| Route type | The route declares | Check | The handler gets | Added to Actix Web with |
|---|---|---|---|---|
| `AuthorizedRoute<P, A>` | A profile and an action | `authorize_api_key_request` | `AuthorizedCaller` | `Routes::authorized` |
| `AuthorizedResourceRoute<P, A, S>` | A profile, an action and the storage of one resource | `authorize_api_key_request`, then `load_resource` | `AuthorizedCaller` and the resource | `Routes::authorized_resource` |
| `AuthenticatedRoute<P>` | A profile only: any caller of that kind | `authenticate_api_key_request` | `VerifiedCaller` | `Routes::authenticated` |
| `PublicRoute` | A kind: `HealthCheck`, `SignUp` or `SignIn` | None | Nothing | `Routes::public` |

`P` is the profile: the kind of caller the route accepts, for example
merchants or administrators. `S` is the storage that one kind of resource is
loaded from, for example payments. A public route must name its kind from
that fixed list. There is no "other".

Use `AuthorizedResourceRoute` for every route whose path names a stored
resource, such as `/payments/{payment_id}`. The library cannot tell from a
path that the check is needed: on a plain `AuthorizedRoute` nothing checks
whose payment it is.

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
use secure_api::resource::{load_resource, ResourceAccessError, ResourceStore};
use secure_api::route::{AuthorizedResourceRoute, Method};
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

**4. Tell the library how to load a payment.** `find` asks storage for the
caller's own payment only. The library then runs `is_in_scope` on whatever
`find` returned, so a query that forgets the merchant filter still does not
hand out another merchant's payment.

```rust
#[derive(Clone, Copy, PartialEq)]
struct PaymentId(u64);

#[derive(Clone)]
struct Payment {
    id: PaymentId,
    merchant_id: String,
}

struct PaymentTable {
    payments: Vec<Payment>,
}

impl ResourceStore for PaymentTable {
    type Identity = Merchant;
    type Id = PaymentId;
    type Resource = Payment;
    type Error = String;

    async fn find(&self, merchant: &Merchant, id: &PaymentId) -> Result<Option<Payment>, String> {
        let found = self
            .payments
            .iter()
            .find(|payment| payment.id == *id && payment.merchant_id == merchant.id);

        Ok(found.cloned())
    }

    fn is_in_scope(&self, merchant: &Merchant, payment: &Payment) -> bool {
        payment.merchant_id == merchant.id
    }
}
```

**5. Declare each route's policy.** The route's type names the profile it
accepts and the storage its resource is loaded from.

```rust
type PaymentRoute = AuthorizedResourceRoute<MerchantKeys, Action, PaymentTable>;

fn read_payment_route() -> PaymentRoute {
    AuthorizedResourceRoute::new(Method::Get, "/payments/{payment_id}", Action::ReadPayment)
}

fn refund_payment_route() -> PaymentRoute {
    AuthorizedResourceRoute::new(
        Method::Post,
        "/payments/{payment_id}/refund",
        Action::RefundPayment,
    )
}
```

A route that names no stored resource, such as `GET /payments`, is an
`AuthorizedRoute<MerchantKeys, Action>` instead. Its `new` takes the same
arguments.

**6. Run the checks before the handler's work.** These are the checks
called by hand, for a service on any web framework. With Actix Web the
adapter calls them for you: see [With Actix Web](#with-actix-web).

```rust
enum Refused {
    Caller(ApiKeyAuthorizationError<String>),
    Payment(ResourceAccessError<String>),
}

async fn read_payment(
    keys: &MerchantKeys,
    payments: &PaymentTable,
    api_key_header: Option<&str>,
    payment_id: PaymentId,
) -> Result<String, Refused> {
    let route = read_payment_route();

    let caller = authorize_api_key_request(route.authorization(), keys, api_key_header)
        .await
        .map_err(Refused::Caller)?;
    let payment = load_resource(&caller, &payment_id, payments)
        .await
        .map_err(Refused::Payment)?;

    // Reached only with a valid key, whose merchant may read payments and
    // owns this payment.
    Ok(format!(
        "payment {} of {}",
        payment.id.0, payment.merchant_id
    ))
}
```

`load_resource` takes the `AuthorizedCaller`, so the payment cannot be loaded
before the key and the action have been checked.

With these six pieces:

| Request | Result |
|---|---|
| A stored key and that merchant's own payment | The handler's work runs |
| No `api-key` header | `MissingKey` |
| A key that is not stored | `UnknownKey` |
| A stored key, on the refund route | `ActionDenied` |
| A stored key and another merchant's payment, or no such payment | `NotFound` |

## With Actix Web

The adapter crate, `secure-api-actix`, serves each route where its
declaration says and runs the check before the handler. Add it next to the
core crate:

```toml
[dependencies]
actix-web = "4"
secure-api-actix = { git = "https://github.com/Asrani-Aman/secure-api" }
serde = { version = "1", features = ["derive"] }
```

Steps 1 to 5 of the quick start stay as they are, with one addition. The
adapter reads the payment's id from the path as a `web::Path<PaymentId>`, so
add `serde::Deserialize` to the `derive` list of `PaymentId`.

Step 6 goes away: a handler does not call the checks. It takes the proof of
the checks, then the loaded resource, then one Actix Web extractor (`()` for
none, a tuple for several).

```rust
use actix_web::{web, App};
use secure_api::action::AuthorizedCaller;
use secure_api::route::{PublicRoute, PublicRouteKind};
use secure_api_actix::{ApiKeyHeader, Routes};

async fn health() -> &'static str {
    "ok"
}

async fn read_payment(
    caller: AuthorizedCaller<Merchant, Action>,
    payment: Payment,
    _no_extractor: (),
) -> String {
    // Reached only with a valid key, whose merchant may read payments and
    // owns this payment.
    let merchant = caller.caller().identity();
    format!("payment {} of {}", payment.id.0, merchant.id)
}

async fn refund_payment(
    _caller: AuthorizedCaller<Merchant, Action>,
    payment: Payment,
    _no_extractor: (),
) -> String {
    format!("refunded payment {}", payment.id.0)
}

fn health_route() -> PublicRoute {
    PublicRoute::new(Method::Get, "/health", PublicRouteKind::HealthCheck)
}

fn routes(merchant_keys: web::Data<MerchantKeys>, payments: web::Data<PaymentTable>) -> Routes {
    Routes::new()
        .public(health_route(), health)
        .authorized_resource(
            read_payment_route(),
            ApiKeyHeader(merchant_keys.clone()),
            payments.clone(),
            read_payment,
        )
        .authorized_resource(
            refund_payment_route(),
            ApiKeyHeader(merchant_keys),
            payments,
            refund_payment,
        )
}
```

`ApiKeyHeader(merchant_keys)` is the credential the route asks for: the
request presents an API key in the header the profile names, and the key is
checked with that profile. The route's type decides which profile is
accepted.

### Why the credential is a sealed trait

The three `Routes` methods that run a check take any credential: a type that
implements the adapter's trait `RequestCredential`. The trait names two
types, the credential's profile and the identity of its callers, and the
methods use both. With `ApiKeyHeader(merchant_keys)`, a credential of the
profile `MerchantKeys`, the compiler requires:

| Argument | Required type |
|---|---|
| The route | Declared for `MerchantKeys`, such as `AuthenticatedRoute<MerchantKeys>` |
| The handler's first argument | A proof for `Merchant`, such as `VerifiedCaller<Merchant>` |

So a merchant route cannot be added with an admin credential, and a handler
cannot be handed a caller of another identity type. Both are compile errors.

You write profiles only. `ApiKeyHeader<P>` is a credential for every `P` that
implements `ApiKeyAuthProfile`, so one implementation in the adapter covers
every API key profile. A new mechanism adds one wrapper type and one
implementation, and the three `Routes` methods stay as they are.
`BearerToken<P>`, for [signed tokens](#signed-tokens), was added that way.

The trait is sealed: only the adapter's types can implement it. An
implementation written by an application could name `MerchantKeys` as its
profile and check requests with something else, and a route declared for
`MerchantKeys` would accept it. The types would agree while the check did
not. The cost is that a new way to present a credential needs a change in
the adapter.

`web::Data` is Actix Web's shared pointer. Build the profile and the storage
once, with `web::Data::new(MerchantKeys { hasher, table })` and
`web::Data::new(PaymentTable { payments })`, and hand the routes to the
application:

```rust
App::new().configure(|config| routes(merchant_keys.clone(), payments.clone()).register(config))
```

Payment 42 belongs to the merchant of the stored key, and payment 43 to
another merchant.

| Request | Answer |
|---|---|
| `GET /health` | 200 |
| `GET /payments/42` with the stored key | 200, from `read_payment` |
| `GET /payments/42` with no key, or a key that is not stored | 401 |
| `POST /payments/42/refund` with the stored key | 403 |
| `GET /payments/43`, `/payments/99` or `/payments/abc` with the stored key | 404 |
| `DELETE /payments/42` | 405 |
| `GET /orders` | 404 |

The 401, 403 and 404 answers of the checks have no body. Nothing is loaded
before the key and the action have been checked, and the handler's own
arguments are not read before all three checks have passed.

A route with no stored resource is added with
`Routes::authorized(route, ApiKeyHeader(merchant_keys), handler)`. Its
handler takes the proof and one extractor.

> [!NOTE]
> The id type must match the path's parameters. For one parameter use a
> single value or a one-field wrapper such as `PaymentId`. For several, use a
> struct whose field names are the parameter names, or a tuple in path
> order. A mismatch is not a compile error: every request to that route is
> answered 404. Give each resource route one test that expects 200.

### Signed tokens

A caller can present a signed token (JWT) in place of an API key. Turn on the
adapter's `jwt` feature. It turns on the core crate's `jwt` feature too:

```toml
secure-api-actix = { git = "https://github.com/Asrani-Aman/secure-api", features = ["jwt"] }
```

You write a profile, as you did for API keys. It names the claims your tokens
carry, the lookup from those claims to a caller, and the key that signatures
are checked with. Its identity can be the same `Merchant`, so a handler does
not change with the credential.

```rust
use secure_api::caller::VerifiedCaller;
use secure_api::jwt::{JwtAuthProfile, JwtCallerRecord, JwtCallerStore, JwtVerificationKey};
use secure_api::route::AuthenticatedRoute;
use secure_api_actix::BearerToken;

// What your sign-in route puts in a token, next to its expiry time (`exp`).
// The library checks `exp`, so it needs no field here.
#[derive(serde::Deserialize)]
struct MerchantClaims {
    merchant_id: String,
}

struct MerchantTable {
    can_refund_by_merchant_id: HashMap<String, bool>,
}

impl JwtCallerStore for MerchantTable {
    type Claims = MerchantClaims;
    type Identity = Merchant;
    type Error = String;

    // Called only for a token whose signature and expiry time are good.
    async fn find(
        &self,
        claims: MerchantClaims,
    ) -> Result<Option<JwtCallerRecord<Merchant>>, String> {
        let Some(can_refund) = self.can_refund_by_merchant_id.get(&claims.merchant_id) else {
            return Ok(None);
        };

        Ok(Some(JwtCallerRecord {
            identity: Merchant {
                id: claims.merchant_id,
                can_refund: *can_refund,
            },
            status: CredentialStatus::Active,
        }))
    }
}

struct MerchantTokens {
    key: JwtVerificationKey,
    merchants: MerchantTable,
}

impl JwtAuthProfile for MerchantTokens {
    type Identity = Merchant;
    type Store = MerchantTable;

    const NAME: &'static str = "merchant token";

    fn verification_key(&self) -> &JwtVerificationKey {
        &self.key
    }

    fn store(&self) -> &MerchantTable {
        &self.merchants
    }
}

fn own_account_route() -> AuthenticatedRoute<MerchantTokens> {
    AuthenticatedRoute::new(Method::Get, "/account")
}

async fn own_account(caller: VerifiedCaller<Merchant>, _no_extractor: ()) -> String {
    format!("account of {}", caller.identity().id)
}

fn token_routes(merchant_tokens: web::Data<MerchantTokens>) -> Routes {
    Routes::new().authenticated(
        own_account_route(),
        BearerToken(merchant_tokens),
        own_account,
    )
}
```

Build the key once, with `JwtVerificationKey::hs256(secret)`. HS256 is the
only algorithm so far, and the secret must be at least 32 bytes.

`BearerToken(merchant_tokens)` is the credential: the request presents the
token as `Authorization: Bearer <token>`, and the token is checked with that
profile. `Routes::authorized` and `Routes::authorized_resource` take it the
same way.

| Request | Answer |
|---|---|
| `Authorization: Bearer <token>` with a good token of a known merchant | 200, from `own_account` |
| No `Authorization` header, another scheme such as `Basic`, or the header sent twice | 401 |
| A token that is not three parts, has a wrong signature, or has expired | 401 |
| A good token whose merchant is not in the table, or is reported as revoked | 401 |

The word `Bearer` is accepted in any letter case. A route accepts one
credential: a route that takes an API key or a token is not built yet.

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
| Adding a route to `Routes` with a credential of a different profile | The route's profile and the credential's profile must match |
| Adding a route to `Routes` whose profile type is not a profile | `ApiKeyHeader` is a credential only when it holds an `ApiKeyAuthProfile`, and `BearerToken` only when it holds a `JwtAuthProfile` |
| Adding an `AuthorizedRoute` with `Routes::authenticated` | That would serve it without its action check |
| Adding an `AuthorizedResourceRoute` with `Routes::authorized` | That would serve it without its resource check |
| Adding an `AuthorizedResourceRoute` with a value of a different storage | The route's type and the value's type must match |
| Writing your own `RequestCredential` | The trait is sealed: only the adapter's types implement it |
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
| `Revoked` | The store reports the key, or the token's caller, as revoked | 401 |
| `Expired` | The expiry time of the key or the token has been reached | 401 |
| `MissingToken` | The request carried no token | 401 |
| `MalformedToken` | Empty, longer than 8192 bytes, a character no token has, or not three parts | 401 |
| `InvalidToken` | Another algorithm, a wrong signature, no expiry time, or claims that cannot be read | 401 |
| `UnknownCaller` | The store knows no caller for the token's claims | 401 |
| `ActionDenied` | Valid key or token, but the caller may not perform the action | 403 |
| `NotFound`, `OutOfScope` | The resource is absent, or belongs to someone else | 404 |
| `Store(error)` | Your database lookup failed | 500 |

## Status

| Part | State |
|---|---|
| API key: shape check, fingerprint, lookup, status, expiry | Done |
| Action check and resource scope check | Done |
| Profiles and the four route types | Done |
| Actix Web adapter (`secure-api-actix`): `Routes` collects public routes with their handlers and registers them; a known path with an undeclared method answers 405 | Done |
| Actix Web adapter: `Routes::authenticated` checks the API key before the handler runs and gives the handler a `VerifiedCaller` | Done |
| Actix Web adapter: `Routes::authorized` also checks the route's action before the handler runs and gives the handler an `AuthorizedCaller` | Done |
| Actix Web adapter: `Routes::authorized_resource` also loads the route's resource for the caller before the handler runs and gives the handler that resource | Done |
| Route listing and start-up validation | Planned |
| Signed tokens (JWT, `jwt` feature): `verify_jwt` checks a token against a `JwtVerificationKey` (HS256, secret of 32 bytes or more; a token is refused from its expiry time, or up to 300 seconds later when the key is given a leeway), asks your `JwtCallerStore` for the caller, and gives a `VerifiedCaller`. A `JwtAuthProfile` groups the key and the store for one kind of caller; `authenticate_jwt_request` and `authorize_jwt_request` check a request against an `AuthenticatedRoute` or an `AuthorizedRoute`. In the adapter (its `jwt` feature), `BearerToken(tokens)` reads the token from `Authorization: Bearer` for all three kinds of checked route. Not built: a route that takes an API key or a token, a token in a cookie, other algorithms | In progress |
| HMAC signatures, encrypted tokens (JWE), mutual TLS | Planned |
| Password sign-in | Planned |

The full plan, with the reason for each design decision, is in
[`docs/PLAN.md`](docs/PLAN.md).

## Safety rules

- **No `unsafe` in this repository's code.** `unsafe_code = "forbid"` is set
  once for the workspace and applies to every target, tests included.
- **The core crate has no dependencies by default.**
- **Optional feature `blake3`.** It adds `Blake3Fingerprinter`, a keyed
  hash for API keys. The `blake3` crate uses `unsafe` internally; this crate
  still has none of its own.
- **Optional feature `jwt`.** Signed tokens, in progress. It adds
  `jsonwebtoken` (default features off, `rust_crypto` backend) and `serde`.
  `jsonwebtoken` has no `unsafe` in its own source; `serde` and many of the
  crates under `jsonwebtoken` do. This crate still has none of its own.
  The adapter's `jwt` feature turns this one on and adds no dependency.
- **The Actix Web adapter is a separate crate.** Only it depends on
  `actix-web` (default features off). `actix-web` and most of the crates it
  builds on use `unsafe` internally; the adapter's own code has none.
- **No async runtime.** The lookups are `async`, and the crate works with
  whichever runtime your service already uses.
- **Minimum Rust version: 1.88.**

## Development

```sh
cargo fmt --check
cargo test --all-features
cargo +1.88.0 test --all-features
cargo clippy --all-features --all-targets
cargo doc --no-deps --all-features --open
```

```
Cargo.toml          workspace: member list, shared settings, the unsafe ban
crates/secure-api/  the core library
  src/api_key/        API-key authentication: key, fingerprint, store, profile, checks
  src/jwt/            signed tokens (feature `jwt`), in progress: UnverifiedJwt, JwtVerificationKey, JwtCallerStore, verify_jwt, JwtAuthProfile, authenticate_jwt_request, authorize_jwt_request
  src/credential.rs   CredentialStatus, shared by every credential type
  src/caller.rs       VerifiedCaller
  src/action.rs       CallerPermissions, AuthorizedCaller
  src/resource.rs     ResourceStore, load_resource
  src/route.rs        AuthorizedRoute, AuthorizedResourceRoute, AuthenticatedRoute, PublicRoute
crates/secure-api-actix/  the Actix Web adapter
  src/routes.rs       Routes: collects routes, registers one Actix resource per path
  src/public.rs       Routes::public
  src/authenticated.rs  Routes::authenticated
  src/authorized.rs     Routes::authorized
  src/authorized_resource.rs  Routes::authorized_resource
  src/compile_fail_tests.rs  no code: tests for what must not compile
  src/credential.rs   RequestCredential: how a request presents a credential
  src/api_key_header.rs ApiKeyHeader: reads the key header of a request and checks the key
  src/bearer_token.rs BearerToken (feature `jwt`): reads the token from `Authorization: Bearer` and checks it
  src/header_text.rs  reads a header that a request may send only once
  src/method.rs       core Method to Actix Method
docs/PLAN.md        goal, decisions, progress, next steps
```

## Licence

No licence has been chosen yet.
