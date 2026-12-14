//! Tests for what must not compile in an application that uses this crate.
//!
//! This module holds no code. Each example below is a doc test marked
//! `compile_fail`: `cargo test` fails if the example starts to compile.
//!
//! Each example repeats its setup, because a doc test is built as a separate
//! program that sees only this crate's public items. Every example has one
//! fault. Where an example has a `routes` function, the fault is that
//! function's last line. A `compile_fail` test passes on any
//! compile error, so after changing an example, build it in a scratch crate
//! and read the real error. The error to expect is named above each example.
//!
//! # `Routes::authenticated`: a value of another profile
//!
//! The route is declared for `MerchantKeys` and is given a credential that
//! holds a value of `AdminKeys`. The two profiles share their storage type
//! and their identity type. Expected: one `E0271` (type mismatch: the
//! credential's profile is `AdminKeys`, the route's is `MerchantKeys`).
//!
//! ```compile_fail
//! use actix_web::web;
//! use secure_api::api_key::{
//!     ApiKeyAuthProfile, ApiKeyFingerprint, ApiKeyFingerprinter, ApiKeyRecord, ApiKeyStore,
//!     UnverifiedApiKey,
//! };
//! use secure_api::caller::VerifiedCaller;
//! use secure_api::route::{AuthenticatedRoute, Method};
//! use secure_api_actix::{ApiKeyHeader, Routes};
//!
//! struct Merchant;
//! struct KeyHasher;
//! impl ApiKeyFingerprinter for KeyHasher {
//!     fn fingerprint(&self, _key: &UnverifiedApiKey) -> ApiKeyFingerprint {
//!         unimplemented!("left out of this example")
//!     }
//! }
//! struct KeyTable;
//! impl ApiKeyStore for KeyTable {
//!     type Identity = Merchant;
//!     type Error = String;
//!     async fn find(
//!         &self,
//!         _fingerprint: &ApiKeyFingerprint,
//!     ) -> Result<Option<ApiKeyRecord<Merchant>>, String> {
//!         unimplemented!("left out of this example")
//!     }
//! }
//! struct MerchantKeys;
//! impl ApiKeyAuthProfile for MerchantKeys {
//!     type Identity = Merchant;
//!     type Fingerprinter = KeyHasher;
//!     type Store = KeyTable;
//!     const NAME: &'static str = "merchant";
//!     const HEADER: &'static str = "api-key";
//!     fn fingerprinter(&self) -> &KeyHasher {
//!         &KeyHasher
//!     }
//!     fn store(&self) -> &KeyTable {
//!         &KeyTable
//!     }
//! }
//! struct AdminKeys;
//! impl ApiKeyAuthProfile for AdminKeys {
//!     type Identity = Merchant;
//!     type Fingerprinter = KeyHasher;
//!     type Store = KeyTable;
//!     const NAME: &'static str = "admin";
//!     const HEADER: &'static str = "api-key";
//!     fn fingerprinter(&self) -> &KeyHasher {
//!         &KeyHasher
//!     }
//!     fn store(&self) -> &KeyTable {
//!         &KeyTable
//!     }
//! }
//!
//! async fn account(_caller: VerifiedCaller<Merchant>, _nothing: ()) -> &'static str {
//!     "account"
//! }
//!
//! fn account_route() -> AuthenticatedRoute<MerchantKeys> {
//!     AuthenticatedRoute::new(Method::Get, "/account")
//! }
//!
//! fn routes(admin_keys: web::Data<AdminKeys>) -> Routes {
//!     Routes::new().authenticated(account_route(), ApiKeyHeader(admin_keys), account)
//! }
//! ```
//!
//! # `Routes::authenticated`: a type that is not a profile
//!
//! `NotAProfile` does not implement `ApiKeyAuthProfile`, so an `ApiKeyHeader`
//! that holds it is not a credential. Expected: one `E0277` (the trait bound
//! `NotAProfile: ApiKeyAuthProfile` is not satisfied).
//!
//! ```compile_fail
//! use actix_web::web;
//! use secure_api::caller::VerifiedCaller;
//! use secure_api::route::{AuthenticatedRoute, Method};
//! use secure_api_actix::{ApiKeyHeader, Routes};
//!
//! struct Merchant;
//! /// Implements none of this library's traits.
//! struct NotAProfile;
//!
//! async fn account(_caller: VerifiedCaller<Merchant>, _nothing: ()) -> &'static str {
//!     "account"
//! }
//!
//! fn account_route() -> AuthenticatedRoute<NotAProfile> {
//!     AuthenticatedRoute::new(Method::Get, "/account")
//! }
//!
//! fn routes(value: web::Data<NotAProfile>) -> Routes {
//!     Routes::new().authenticated(account_route(), ApiKeyHeader(value), account)
//! }
//! ```
//!
//! # `Routes::authenticated`: a route that declares an action
//!
//! An `AuthorizedRoute` added this way would be served without its action
//! check. Expected: one `E0308` (mismatched types).
//!
//! ```compile_fail
//! use actix_web::web;
//! use secure_api::action::CallerPermissions;
//! use secure_api::api_key::{
//!     ApiKeyAuthProfile, ApiKeyFingerprint, ApiKeyFingerprinter, ApiKeyRecord, ApiKeyStore,
//!     UnverifiedApiKey,
//! };
//! use secure_api::caller::VerifiedCaller;
//! use secure_api::route::{AuthorizedRoute, Method};
//! use secure_api_actix::{ApiKeyHeader, Routes};
//!
//! #[derive(Clone)]
//! enum Action {
//!     ReadAccount,
//! }
//! struct Merchant;
//! impl CallerPermissions for Merchant {
//!     type Action = Action;
//!     fn permits(&self, _action: &Action) -> bool {
//!         true
//!     }
//! }
//! struct KeyHasher;
//! impl ApiKeyFingerprinter for KeyHasher {
//!     fn fingerprint(&self, _key: &UnverifiedApiKey) -> ApiKeyFingerprint {
//!         unimplemented!("left out of this example")
//!     }
//! }
//! struct KeyTable;
//! impl ApiKeyStore for KeyTable {
//!     type Identity = Merchant;
//!     type Error = String;
//!     async fn find(
//!         &self,
//!         _fingerprint: &ApiKeyFingerprint,
//!     ) -> Result<Option<ApiKeyRecord<Merchant>>, String> {
//!         unimplemented!("left out of this example")
//!     }
//! }
//! struct MerchantKeys;
//! impl ApiKeyAuthProfile for MerchantKeys {
//!     type Identity = Merchant;
//!     type Fingerprinter = KeyHasher;
//!     type Store = KeyTable;
//!     const NAME: &'static str = "merchant";
//!     const HEADER: &'static str = "api-key";
//!     fn fingerprinter(&self) -> &KeyHasher {
//!         &KeyHasher
//!     }
//!     fn store(&self) -> &KeyTable {
//!         &KeyTable
//!     }
//! }
//!
//! async fn account(_caller: VerifiedCaller<Merchant>, _nothing: ()) -> &'static str {
//!     "account"
//! }
//!
//! fn account_route() -> AuthorizedRoute<MerchantKeys, Action> {
//!     AuthorizedRoute::new(Method::Get, "/account", Action::ReadAccount)
//! }
//!
//! fn routes(merchant_keys: web::Data<MerchantKeys>) -> Routes {
//!     Routes::new().authenticated(account_route(), ApiKeyHeader(merchant_keys), account)
//! }
//! ```
//!
//! # `Routes::authorized`: a value of another profile
//!
//! The same fault as the first example, on a route that declares an action.
//! Expected: one `E0271` (type mismatch).
//!
//! ```compile_fail
//! use actix_web::web;
//! use secure_api::action::{AuthorizedCaller, CallerPermissions};
//! use secure_api::api_key::{
//!     ApiKeyAuthProfile, ApiKeyFingerprint, ApiKeyFingerprinter, ApiKeyRecord, ApiKeyStore,
//!     UnverifiedApiKey,
//! };
//! use secure_api::route::{AuthorizedRoute, Method};
//! use secure_api_actix::{ApiKeyHeader, Routes};
//!
//! #[derive(Clone)]
//! enum Action {
//!     ReadAccount,
//! }
//! struct Merchant;
//! impl CallerPermissions for Merchant {
//!     type Action = Action;
//!     fn permits(&self, _action: &Action) -> bool {
//!         true
//!     }
//! }
//! struct KeyHasher;
//! impl ApiKeyFingerprinter for KeyHasher {
//!     fn fingerprint(&self, _key: &UnverifiedApiKey) -> ApiKeyFingerprint {
//!         unimplemented!("left out of this example")
//!     }
//! }
//! struct KeyTable;
//! impl ApiKeyStore for KeyTable {
//!     type Identity = Merchant;
//!     type Error = String;
//!     async fn find(
//!         &self,
//!         _fingerprint: &ApiKeyFingerprint,
//!     ) -> Result<Option<ApiKeyRecord<Merchant>>, String> {
//!         unimplemented!("left out of this example")
//!     }
//! }
//! struct MerchantKeys;
//! impl ApiKeyAuthProfile for MerchantKeys {
//!     type Identity = Merchant;
//!     type Fingerprinter = KeyHasher;
//!     type Store = KeyTable;
//!     const NAME: &'static str = "merchant";
//!     const HEADER: &'static str = "api-key";
//!     fn fingerprinter(&self) -> &KeyHasher {
//!         &KeyHasher
//!     }
//!     fn store(&self) -> &KeyTable {
//!         &KeyTable
//!     }
//! }
//! struct AdminKeys;
//! impl ApiKeyAuthProfile for AdminKeys {
//!     type Identity = Merchant;
//!     type Fingerprinter = KeyHasher;
//!     type Store = KeyTable;
//!     const NAME: &'static str = "admin";
//!     const HEADER: &'static str = "api-key";
//!     fn fingerprinter(&self) -> &KeyHasher {
//!         &KeyHasher
//!     }
//!     fn store(&self) -> &KeyTable {
//!         &KeyTable
//!     }
//! }
//!
//! async fn account(_caller: AuthorizedCaller<Merchant, Action>, _nothing: ()) -> &'static str {
//!     "account"
//! }
//!
//! fn account_route() -> AuthorizedRoute<MerchantKeys, Action> {
//!     AuthorizedRoute::new(Method::Get, "/account", Action::ReadAccount)
//! }
//!
//! fn routes(admin_keys: web::Data<AdminKeys>) -> Routes {
//!     Routes::new().authorized(account_route(), ApiKeyHeader(admin_keys), account)
//! }
//! ```
//!
//! # `Routes::authorized`: a route that declares a resource
//!
//! An `AuthorizedResourceRoute` added this way would be served without its
//! resource check. Expected: one `E0308` (mismatched types).
//!
//! ```compile_fail
//! use actix_web::web;
//! use secure_api::action::{AuthorizedCaller, CallerPermissions};
//! use secure_api::api_key::{
//!     ApiKeyAuthProfile, ApiKeyFingerprint, ApiKeyFingerprinter, ApiKeyRecord, ApiKeyStore,
//!     UnverifiedApiKey,
//! };
//! use secure_api::resource::ResourceStore;
//! use secure_api::route::{AuthorizedResourceRoute, Method};
//! use secure_api_actix::{ApiKeyHeader, Routes};
//!
//! #[derive(Clone)]
//! enum Action {
//!     ReadAccount,
//! }
//! struct Merchant;
//! impl CallerPermissions for Merchant {
//!     type Action = Action;
//!     fn permits(&self, _action: &Action) -> bool {
//!         true
//!     }
//! }
//! struct KeyHasher;
//! impl ApiKeyFingerprinter for KeyHasher {
//!     fn fingerprint(&self, _key: &UnverifiedApiKey) -> ApiKeyFingerprint {
//!         unimplemented!("left out of this example")
//!     }
//! }
//! struct KeyTable;
//! impl ApiKeyStore for KeyTable {
//!     type Identity = Merchant;
//!     type Error = String;
//!     async fn find(
//!         &self,
//!         _fingerprint: &ApiKeyFingerprint,
//!     ) -> Result<Option<ApiKeyRecord<Merchant>>, String> {
//!         unimplemented!("left out of this example")
//!     }
//! }
//! struct MerchantKeys;
//! impl ApiKeyAuthProfile for MerchantKeys {
//!     type Identity = Merchant;
//!     type Fingerprinter = KeyHasher;
//!     type Store = KeyTable;
//!     const NAME: &'static str = "merchant";
//!     const HEADER: &'static str = "api-key";
//!     fn fingerprinter(&self) -> &KeyHasher {
//!         &KeyHasher
//!     }
//!     fn store(&self) -> &KeyTable {
//!         &KeyTable
//!     }
//! }
//! struct Account;
//! struct AccountTable;
//! impl ResourceStore for AccountTable {
//!     type Identity = Merchant;
//!     type Id = u32;
//!     type Resource = Account;
//!     type Error = String;
//!     async fn find(&self, _merchant: &Merchant, _number: &u32) -> Result<Option<Account>, String> {
//!         unimplemented!("left out of this example")
//!     }
//!     fn is_in_scope(&self, _merchant: &Merchant, _account: &Account) -> bool {
//!         unimplemented!("left out of this example")
//!     }
//! }
//!
//! async fn account(_caller: AuthorizedCaller<Merchant, Action>, _nothing: ()) -> &'static str {
//!     "account"
//! }
//!
//! fn account_route() -> AuthorizedResourceRoute<MerchantKeys, Action, AccountTable> {
//!     AuthorizedResourceRoute::new(Method::Get, "/accounts/{n}", Action::ReadAccount)
//! }
//!
//! fn routes(merchant_keys: web::Data<MerchantKeys>) -> Routes {
//!     Routes::new().authorized(account_route(), ApiKeyHeader(merchant_keys), account)
//! }
//! ```
//!
//! # `Routes::authorized_resource`: a value of another storage
//!
//! The route is declared for `AccountTable` and is given a value of
//! `ClosedAccountTable`. The two share their identity, id and resource
//! types. Expected: one `E0308` (mismatched types).
//!
//! ```compile_fail
//! use actix_web::web;
//! use secure_api::action::{AuthorizedCaller, CallerPermissions};
//! use secure_api::api_key::{
//!     ApiKeyAuthProfile, ApiKeyFingerprint, ApiKeyFingerprinter, ApiKeyRecord, ApiKeyStore,
//!     UnverifiedApiKey,
//! };
//! use secure_api::resource::ResourceStore;
//! use secure_api::route::{AuthorizedResourceRoute, Method};
//! use secure_api_actix::{ApiKeyHeader, Routes};
//!
//! #[derive(Clone)]
//! enum Action {
//!     ReadAccount,
//! }
//! struct Merchant;
//! impl CallerPermissions for Merchant {
//!     type Action = Action;
//!     fn permits(&self, _action: &Action) -> bool {
//!         true
//!     }
//! }
//! struct KeyHasher;
//! impl ApiKeyFingerprinter for KeyHasher {
//!     fn fingerprint(&self, _key: &UnverifiedApiKey) -> ApiKeyFingerprint {
//!         unimplemented!("left out of this example")
//!     }
//! }
//! struct KeyTable;
//! impl ApiKeyStore for KeyTable {
//!     type Identity = Merchant;
//!     type Error = String;
//!     async fn find(
//!         &self,
//!         _fingerprint: &ApiKeyFingerprint,
//!     ) -> Result<Option<ApiKeyRecord<Merchant>>, String> {
//!         unimplemented!("left out of this example")
//!     }
//! }
//! struct MerchantKeys;
//! impl ApiKeyAuthProfile for MerchantKeys {
//!     type Identity = Merchant;
//!     type Fingerprinter = KeyHasher;
//!     type Store = KeyTable;
//!     const NAME: &'static str = "merchant";
//!     const HEADER: &'static str = "api-key";
//!     fn fingerprinter(&self) -> &KeyHasher {
//!         &KeyHasher
//!     }
//!     fn store(&self) -> &KeyTable {
//!         &KeyTable
//!     }
//! }
//! struct Account;
//! struct AccountTable;
//! impl ResourceStore for AccountTable {
//!     type Identity = Merchant;
//!     type Id = u32;
//!     type Resource = Account;
//!     type Error = String;
//!     async fn find(&self, _merchant: &Merchant, _number: &u32) -> Result<Option<Account>, String> {
//!         unimplemented!("left out of this example")
//!     }
//!     fn is_in_scope(&self, _merchant: &Merchant, _account: &Account) -> bool {
//!         unimplemented!("left out of this example")
//!     }
//! }
//! struct ClosedAccountTable;
//! impl ResourceStore for ClosedAccountTable {
//!     type Identity = Merchant;
//!     type Id = u32;
//!     type Resource = Account;
//!     type Error = String;
//!     async fn find(&self, _merchant: &Merchant, _number: &u32) -> Result<Option<Account>, String> {
//!         unimplemented!("left out of this example")
//!     }
//!     fn is_in_scope(&self, _merchant: &Merchant, _account: &Account) -> bool {
//!         unimplemented!("left out of this example")
//!     }
//! }
//!
//! async fn account(
//!     _caller: AuthorizedCaller<Merchant, Action>,
//!     _account: Account,
//!     _nothing: (),
//! ) -> &'static str {
//!     "account"
//! }
//!
//! fn account_route() -> AuthorizedResourceRoute<MerchantKeys, Action, AccountTable> {
//!     AuthorizedResourceRoute::new(Method::Get, "/accounts/{n}", Action::ReadAccount)
//! }
//!
//! fn routes(
//!     merchant_keys: web::Data<MerchantKeys>,
//!     closed_accounts: web::Data<ClosedAccountTable>,
//! ) -> Routes {
//!     Routes::new().authorized_resource(
//!         account_route(),
//!         ApiKeyHeader(merchant_keys),
//!         closed_accounts,
//!         account,
//!     )
//! }
//! ```
//!
//! # `RequestCredential`: an implementation written by the application
//!
//! The trait is sealed, so only this crate's types implement it. The fault
//! is the `impl` itself. Expected: one `E0277` (the trait bound
//! `OwnCredential: Sealed` is not satisfied).
//!
//! ```compile_fail
//! use actix_web::http::StatusCode;
//! use actix_web::HttpRequest;
//! use secure_api::action::{AuthorizedCaller, CallerPermissions};
//! use secure_api::caller::VerifiedCaller;
//! use secure_api::route::{AuthenticatedRoute, AuthorizedRoute};
//! use secure_api_actix::RequestCredential;
//!
//! struct Action;
//! struct Merchant;
//! impl CallerPermissions for Merchant {
//!     type Action = Action;
//!     fn permits(&self, _action: &Action) -> bool {
//!         true
//!     }
//! }
//! struct MerchantKeys;
//!
//! #[derive(Clone)]
//! struct OwnCredential;
//!
//! impl RequestCredential for OwnCredential {
//!     type Profile = MerchantKeys;
//!     type Identity = Merchant;
//!
//!     async fn authenticate(
//!         &self,
//!         _route: &AuthenticatedRoute<MerchantKeys>,
//!         _request: &HttpRequest,
//!     ) -> Result<VerifiedCaller<Merchant>, StatusCode> {
//!         Err(StatusCode::UNAUTHORIZED)
//!     }
//!
//!     async fn authorize<A>(
//!         &self,
//!         _route: &AuthorizedRoute<MerchantKeys, A>,
//!         _request: &HttpRequest,
//!     ) -> Result<AuthorizedCaller<Merchant, A>, StatusCode>
//!     where
//!         Merchant: CallerPermissions<Action = A>,
//!         A: Clone,
//!     {
//!         Err(StatusCode::UNAUTHORIZED)
//!     }
//! }
//! ```

/// # `BearerToken`: a type that is not a token profile
///
/// `NotAProfile` does not implement `JwtAuthProfile`, so a `BearerToken` that
/// holds it is not a credential. Expected: one `E0277` (the trait bound
/// `NotAProfile: JwtAuthProfile` is not satisfied).
///
/// This example is on a module of its own because `BearerToken` exists only
/// with the `jwt` feature. Without the feature the example would fail on its
/// `use` line and still count as a passing test.
///
/// ```compile_fail
/// use actix_web::web;
/// use secure_api::caller::VerifiedCaller;
/// use secure_api::route::{AuthenticatedRoute, Method};
/// use secure_api_actix::{BearerToken, Routes};
///
/// struct Merchant;
/// /// Implements none of this library's traits.
/// struct NotAProfile;
///
/// async fn account(_caller: VerifiedCaller<Merchant>, _nothing: ()) -> &'static str {
///     "account"
/// }
///
/// fn account_route() -> AuthenticatedRoute<NotAProfile> {
///     AuthenticatedRoute::new(Method::Get, "/account")
/// }
///
/// fn routes(value: web::Data<NotAProfile>) -> Routes {
///     Routes::new().authenticated(account_route(), BearerToken(value), account)
/// }
/// ```
#[cfg(feature = "jwt")]
mod with_the_jwt_feature {}
