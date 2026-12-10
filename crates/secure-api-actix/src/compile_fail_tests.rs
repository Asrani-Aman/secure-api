//! Tests for what must not compile when routes are added to `Routes`.
//!
//! This module holds no code. Each example below is a doc test marked
//! `compile_fail`: `cargo test` fails if the example starts to compile.
//!
//! Each example repeats its setup, because a doc test is built as a separate
//! program that sees only this crate's public items. Every example has one
//! fault, in the last line of `routes`. A `compile_fail` test passes on any
//! compile error, so after changing an example, build it in a scratch crate
//! and read the real error. The error to expect is named above each example.
//!
//! # `Routes::authenticated`: a value of another profile
//!
//! The route is declared for `MerchantKeys` and is given a value of
//! `AdminKeys`. The two profiles share their storage type and their identity
//! type. Expected: one `E0308` (mismatched types).
//!
//! ```compile_fail
//! use actix_web::web;
//! use secure_api::api_key::{
//!     ApiKeyAuthProfile, ApiKeyFingerprint, ApiKeyFingerprinter, ApiKeyRecord, ApiKeyStore,
//!     UnverifiedApiKey,
//! };
//! use secure_api::caller::VerifiedCaller;
//! use secure_api::route::{AuthenticatedRoute, Method};
//! use secure_api_actix::Routes;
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
//!     Routes::new().authenticated(account_route(), admin_keys, account)
//! }
//! ```
//!
//! # `Routes::authenticated`: a type that is not a profile
//!
//! `NotAProfile` does not implement `ApiKeyAuthProfile`. Expected: only
//! `E0277` (trait bound not satisfied).
//!
//! ```compile_fail
//! use actix_web::web;
//! use secure_api::caller::VerifiedCaller;
//! use secure_api::route::{AuthenticatedRoute, Method};
//! use secure_api_actix::Routes;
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
//!     Routes::new().authenticated(account_route(), value, account)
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
//! use secure_api_actix::Routes;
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
//!     AuthorizedRoute::new(Method::Get, "/account", Action::ReadAccount, "account")
//! }
//!
//! fn routes(merchant_keys: web::Data<MerchantKeys>) -> Routes {
//!     Routes::new().authenticated(account_route(), merchant_keys, account)
//! }
//! ```
//!
//! # `Routes::authorized`: a value of another profile
//!
//! The same fault as the first example, on a route that declares an action.
//! Expected: one `E0308` (mismatched types).
//!
//! ```compile_fail
//! use actix_web::web;
//! use secure_api::action::{AuthorizedCaller, CallerPermissions};
//! use secure_api::api_key::{
//!     ApiKeyAuthProfile, ApiKeyFingerprint, ApiKeyFingerprinter, ApiKeyRecord, ApiKeyStore,
//!     UnverifiedApiKey,
//! };
//! use secure_api::route::{AuthorizedRoute, Method};
//! use secure_api_actix::Routes;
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
//!     AuthorizedRoute::new(Method::Get, "/account", Action::ReadAccount, "account")
//! }
//!
//! fn routes(admin_keys: web::Data<AdminKeys>) -> Routes {
//!     Routes::new().authorized(account_route(), admin_keys, account)
//! }
//! ```
