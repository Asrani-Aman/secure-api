//! Tests for what must not compile in the API-key request checks.
//!
//! This module holds no code. Each example below is a doc test marked
//! `compile_fail`: `cargo test` fails if the example starts to compile.
//!
//! The examples live here, and not in the documentation of the functions
//! they test, because each one repeats the same setup. A doc test is built
//! as a separate program that sees only this crate's public items, so the
//! setup cannot be shared.
//!
//! Every example has one fault, in the last line of `check_request`. A
//! `compile_fail` test passes on any compile error, so after changing an
//! example, build it in a scratch crate and read the real error. Each one
//! must give a single `E0308` (mismatched types).
//!
//! # `authorize_api_key_request`: the wrong profile
//!
//! The route is declared for `SecretKeys` and checked with
//! `PublishableKeys`. The two profiles share their storage type and their
//! identity type.
//!
//! ```compile_fail
//! use secure_api::action::{AuthorizedCaller, CallerPermissions};
//! use secure_api::api_key::{
//!     authorize_api_key_request, ApiKeyAuthProfile, ApiKeyAuthorizationError, ApiKeyFingerprint,
//!     ApiKeyFingerprinter, ApiKeyRecord, ApiKeyStore, UnverifiedApiKey,
//! };
//! use secure_api::route::{AuthorizedRoute, Method};
//!
//! #[derive(Clone)]
//! enum Action {
//!     ReadPayment,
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
//! struct SecretKeys {
//!     hasher: KeyHasher,
//!     table: KeyTable,
//! }
//! impl ApiKeyAuthProfile for SecretKeys {
//!     type Identity = Merchant;
//!     type Fingerprinter = KeyHasher;
//!     type Store = KeyTable;
//!     const NAME: &'static str = "secret key";
//!     const HEADER: &'static str = "api-key";
//!     fn fingerprinter(&self) -> &KeyHasher {
//!         &self.hasher
//!     }
//!     fn store(&self) -> &KeyTable {
//!         &self.table
//!     }
//! }
//! struct PublishableKeys {
//!     hasher: KeyHasher,
//!     table: KeyTable,
//! }
//! impl ApiKeyAuthProfile for PublishableKeys {
//!     type Identity = Merchant;
//!     type Fingerprinter = KeyHasher;
//!     type Store = KeyTable;
//!     const NAME: &'static str = "publishable key";
//!     const HEADER: &'static str = "api-key";
//!     fn fingerprinter(&self) -> &KeyHasher {
//!         &self.hasher
//!     }
//!     fn store(&self) -> &KeyTable {
//!         &self.table
//!     }
//! }
//!
//! fn read_payment_route() -> AuthorizedRoute<SecretKeys, Action> {
//!     AuthorizedRoute::new(
//!         Method::Get,
//!         "/payments/{payment_id}",
//!         Action::ReadPayment,
//!         "payment",
//!     )
//! }
//!
//! async fn check_request(
//!     keys: &PublishableKeys,
//!     presented_key: Option<&str>,
//! ) -> Result<AuthorizedCaller<Merchant, Action>, ApiKeyAuthorizationError<String>> {
//!     authorize_api_key_request(&read_payment_route(), keys, presented_key).await
//! }
//! ```
//!
//! # `authorize_api_key_request`: a public route
//!
//! A `PublicRoute` requires no credential and is a different type from an
//! `AuthorizedRoute`.
//!
//! ```compile_fail
//! use secure_api::action::{AuthorizedCaller, CallerPermissions};
//! use secure_api::api_key::{
//!     authorize_api_key_request, ApiKeyAuthProfile, ApiKeyAuthorizationError, ApiKeyFingerprint,
//!     ApiKeyFingerprinter, ApiKeyRecord, ApiKeyStore, UnverifiedApiKey,
//! };
//! use secure_api::route::{Method, PublicRoute, PublicRouteKind};
//!
//! #[derive(Clone)]
//! enum Action {
//!     ReadPayment,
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
//! struct SecretKeys {
//!     hasher: KeyHasher,
//!     table: KeyTable,
//! }
//! impl ApiKeyAuthProfile for SecretKeys {
//!     type Identity = Merchant;
//!     type Fingerprinter = KeyHasher;
//!     type Store = KeyTable;
//!     const NAME: &'static str = "secret key";
//!     const HEADER: &'static str = "api-key";
//!     fn fingerprinter(&self) -> &KeyHasher {
//!         &self.hasher
//!     }
//!     fn store(&self) -> &KeyTable {
//!         &self.table
//!     }
//! }
//!
//! async fn check_request(
//!     keys: &SecretKeys,
//!     presented_key: Option<&str>,
//! ) -> Result<AuthorizedCaller<Merchant, Action>, ApiKeyAuthorizationError<String>> {
//!     let health = PublicRoute::new(Method::Get, "/health", PublicRouteKind::HealthCheck);
//!
//!     authorize_api_key_request(&health, keys, presented_key).await
//! }
//! ```
//!
//! # `authorize_api_key_request`: an authenticated route
//!
//! An `AuthenticatedRoute` declares no action, so there is nothing to check
//! its caller against.
//!
//! ```compile_fail
//! use secure_api::action::{AuthorizedCaller, CallerPermissions};
//! use secure_api::api_key::{
//!     authorize_api_key_request, ApiKeyAuthProfile, ApiKeyAuthorizationError, ApiKeyFingerprint,
//!     ApiKeyFingerprinter, ApiKeyRecord, ApiKeyStore, UnverifiedApiKey,
//! };
//! use secure_api::route::{AuthenticatedRoute, Method};
//!
//! #[derive(Clone)]
//! enum Action {
//!     ReadPayment,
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
//! struct SecretKeys {
//!     hasher: KeyHasher,
//!     table: KeyTable,
//! }
//! impl ApiKeyAuthProfile for SecretKeys {
//!     type Identity = Merchant;
//!     type Fingerprinter = KeyHasher;
//!     type Store = KeyTable;
//!     const NAME: &'static str = "secret key";
//!     const HEADER: &'static str = "api-key";
//!     fn fingerprinter(&self) -> &KeyHasher {
//!         &self.hasher
//!     }
//!     fn store(&self) -> &KeyTable {
//!         &self.table
//!     }
//! }
//!
//! async fn check_request(
//!     keys: &SecretKeys,
//!     presented_key: Option<&str>,
//! ) -> Result<AuthorizedCaller<Merchant, Action>, ApiKeyAuthorizationError<String>> {
//!     let own_account: AuthenticatedRoute<SecretKeys> =
//!         AuthenticatedRoute::new(Method::Get, "/account");
//!
//!     authorize_api_key_request(&own_account, keys, presented_key).await
//! }
//! ```
//!
//! # `authenticate_api_key_request`: an authorized route
//!
//! An `AuthorizedRoute` declares an action. Sending it through the check
//! that tests no action would skip that action check.
//!
//! ```compile_fail
//! use secure_api::api_key::{
//!     authenticate_api_key_request, ApiKeyAuthProfile, ApiKeyAuthenticationError,
//!     ApiKeyFingerprint, ApiKeyFingerprinter, ApiKeyRecord, ApiKeyStore, UnverifiedApiKey,
//! };
//! use secure_api::caller::VerifiedCaller;
//! use secure_api::route::{AuthorizedRoute, Method};
//!
//! enum Action {
//!     RefundPayment,
//! }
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
//! struct SecretKeys {
//!     hasher: KeyHasher,
//!     table: KeyTable,
//! }
//! impl ApiKeyAuthProfile for SecretKeys {
//!     type Identity = Merchant;
//!     type Fingerprinter = KeyHasher;
//!     type Store = KeyTable;
//!     const NAME: &'static str = "secret key";
//!     const HEADER: &'static str = "api-key";
//!     fn fingerprinter(&self) -> &KeyHasher {
//!         &self.hasher
//!     }
//!     fn store(&self) -> &KeyTable {
//!         &self.table
//!     }
//! }
//!
//! async fn check_request(
//!     keys: &SecretKeys,
//!     presented_key: Option<&str>,
//! ) -> Result<VerifiedCaller<Merchant>, ApiKeyAuthenticationError<String>> {
//!     let refund: AuthorizedRoute<SecretKeys, Action> = AuthorizedRoute::new(
//!         Method::Post,
//!         "/payments/{payment_id}/refund",
//!         Action::RefundPayment,
//!         "payment",
//!     );
//!
//!     authenticate_api_key_request(&refund, keys, presented_key).await
//! }
//! ```
//!
//! # `authenticate_api_key_request`: the wrong profile
//!
//! The route is declared for `SecretKeys` and checked with
//! `PublishableKeys`.
//!
//! ```compile_fail
//! use secure_api::api_key::{
//!     authenticate_api_key_request, ApiKeyAuthProfile, ApiKeyAuthenticationError,
//!     ApiKeyFingerprint, ApiKeyFingerprinter, ApiKeyRecord, ApiKeyStore, UnverifiedApiKey,
//! };
//! use secure_api::caller::VerifiedCaller;
//! use secure_api::route::{AuthenticatedRoute, Method};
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
//! struct SecretKeys {
//!     hasher: KeyHasher,
//!     table: KeyTable,
//! }
//! impl ApiKeyAuthProfile for SecretKeys {
//!     type Identity = Merchant;
//!     type Fingerprinter = KeyHasher;
//!     type Store = KeyTable;
//!     const NAME: &'static str = "secret key";
//!     const HEADER: &'static str = "api-key";
//!     fn fingerprinter(&self) -> &KeyHasher {
//!         &self.hasher
//!     }
//!     fn store(&self) -> &KeyTable {
//!         &self.table
//!     }
//! }
//! struct PublishableKeys {
//!     hasher: KeyHasher,
//!     table: KeyTable,
//! }
//! impl ApiKeyAuthProfile for PublishableKeys {
//!     type Identity = Merchant;
//!     type Fingerprinter = KeyHasher;
//!     type Store = KeyTable;
//!     const NAME: &'static str = "publishable key";
//!     const HEADER: &'static str = "api-key";
//!     fn fingerprinter(&self) -> &KeyHasher {
//!         &self.hasher
//!     }
//!     fn store(&self) -> &KeyTable {
//!         &self.table
//!     }
//! }
//!
//! fn own_account_route() -> AuthenticatedRoute<SecretKeys> {
//!     AuthenticatedRoute::new(Method::Get, "/account")
//! }
//!
//! async fn check_request(
//!     keys: &PublishableKeys,
//!     presented_key: Option<&str>,
//! ) -> Result<VerifiedCaller<Merchant>, ApiKeyAuthenticationError<String>> {
//!     authenticate_api_key_request(&own_account_route(), keys, presented_key).await
//! }
//! ```
