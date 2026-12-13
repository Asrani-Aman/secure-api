//! Tests for what must not compile in the token profile and request checks.
//!
//! This module holds no code. Each example below is a doc test marked
//! `compile_fail`: `cargo test` fails if the example starts to compile.
//!
//! The examples live here, and not in the documentation of the items they
//! test, because each one repeats the same setup. A doc test is built as a
//! separate program that sees only this crate's public items, so the setup
//! cannot be shared.
//!
//! Every example has one fault. In the first four it is the last line of
//! `check_request`, and each must give a single `E0308` (mismatched types).
//! The last one must give a single `E0271` (an associated type is not the one
//! required). A `compile_fail` test passes on any compile error, so after
//! changing an example, build it in a scratch crate and read the real error.
//!
//! # `authorize_jwt_request`: the wrong profile
//!
//! The route is declared for `UserTokens` and checked with `PartnerTokens`.
//! The two profiles share their storage type and their identity type.
//!
//! ```compile_fail
//! use secure_api::action::{AuthorizedCaller, CallerPermissions};
//! use secure_api::jwt::{
//!     authorize_jwt_request, JwtAuthProfile, JwtAuthorizationError, JwtCallerRecord,
//!     JwtCallerStore, JwtVerificationKey,
//! };
//! use secure_api::route::{AuthorizedRoute, Method};
//! use serde::Deserialize;
//!
//! #[derive(Clone)]
//! enum Action {
//!     ListRefunds,
//! }
//! struct User;
//! impl CallerPermissions for User {
//!     type Action = Action;
//!     fn permits(&self, _action: &Action) -> bool {
//!         true
//!     }
//! }
//! #[derive(Deserialize)]
//! struct Claims {
//!     user_id: String,
//! }
//! struct Users;
//! impl JwtCallerStore for Users {
//!     type Claims = Claims;
//!     type Identity = User;
//!     type Error = String;
//!     async fn find(&self, _claims: Claims) -> Result<Option<JwtCallerRecord<User>>, String> {
//!         unimplemented!("left out of this example")
//!     }
//! }
//! struct UserTokens {
//!     key: JwtVerificationKey,
//!     users: Users,
//! }
//! impl JwtAuthProfile for UserTokens {
//!     type Identity = User;
//!     type Store = Users;
//!     const NAME: &'static str = "dashboard user";
//!     fn verification_key(&self) -> &JwtVerificationKey {
//!         &self.key
//!     }
//!     fn store(&self) -> &Users {
//!         &self.users
//!     }
//! }
//! struct PartnerTokens {
//!     key: JwtVerificationKey,
//!     users: Users,
//! }
//! impl JwtAuthProfile for PartnerTokens {
//!     type Identity = User;
//!     type Store = Users;
//!     const NAME: &'static str = "partner service";
//!     fn verification_key(&self) -> &JwtVerificationKey {
//!         &self.key
//!     }
//!     fn store(&self) -> &Users {
//!         &self.users
//!     }
//! }
//!
//! fn list_refunds_route() -> AuthorizedRoute<UserTokens, Action> {
//!     AuthorizedRoute::new(Method::Get, "/refunds", Action::ListRefunds)
//! }
//!
//! async fn check_request(
//!     tokens: &PartnerTokens,
//!     presented_token: Option<&str>,
//! ) -> Result<AuthorizedCaller<User, Action>, JwtAuthorizationError<String>> {
//!     authorize_jwt_request(&list_refunds_route(), tokens, presented_token).await
//! }
//! ```
//!
//! # `authorize_jwt_request`: an authenticated route
//!
//! An `AuthenticatedRoute` declares no action, so there is nothing to check
//! its caller against.
//!
//! ```compile_fail
//! use secure_api::action::{AuthorizedCaller, CallerPermissions};
//! use secure_api::jwt::{
//!     authorize_jwt_request, JwtAuthProfile, JwtAuthorizationError, JwtCallerRecord,
//!     JwtCallerStore, JwtVerificationKey,
//! };
//! use secure_api::route::{AuthenticatedRoute, Method};
//! use serde::Deserialize;
//!
//! #[derive(Clone)]
//! enum Action {
//!     ListRefunds,
//! }
//! struct User;
//! impl CallerPermissions for User {
//!     type Action = Action;
//!     fn permits(&self, _action: &Action) -> bool {
//!         true
//!     }
//! }
//! #[derive(Deserialize)]
//! struct Claims {
//!     user_id: String,
//! }
//! struct Users;
//! impl JwtCallerStore for Users {
//!     type Claims = Claims;
//!     type Identity = User;
//!     type Error = String;
//!     async fn find(&self, _claims: Claims) -> Result<Option<JwtCallerRecord<User>>, String> {
//!         unimplemented!("left out of this example")
//!     }
//! }
//! struct UserTokens {
//!     key: JwtVerificationKey,
//!     users: Users,
//! }
//! impl JwtAuthProfile for UserTokens {
//!     type Identity = User;
//!     type Store = Users;
//!     const NAME: &'static str = "dashboard user";
//!     fn verification_key(&self) -> &JwtVerificationKey {
//!         &self.key
//!     }
//!     fn store(&self) -> &Users {
//!         &self.users
//!     }
//! }
//!
//! fn own_profile_route() -> AuthenticatedRoute<UserTokens> {
//!     AuthenticatedRoute::new(Method::Get, "/user")
//! }
//!
//! async fn check_request(
//!     tokens: &UserTokens,
//!     presented_token: Option<&str>,
//! ) -> Result<AuthorizedCaller<User, Action>, JwtAuthorizationError<String>> {
//!     authorize_jwt_request(&own_profile_route(), tokens, presented_token).await
//! }
//! ```
//!
//! # `authenticate_jwt_request`: an authorized route
//!
//! An `AuthorizedRoute` declares an action. Sending it through the check
//! that tests no action would skip that action check.
//!
//! ```compile_fail
//! use secure_api::caller::VerifiedCaller;
//! use secure_api::jwt::{
//!     authenticate_jwt_request, JwtAuthProfile, JwtAuthenticationError, JwtCallerRecord,
//!     JwtCallerStore, JwtVerificationKey,
//! };
//! use secure_api::route::{AuthorizedRoute, Method};
//! use serde::Deserialize;
//!
//! #[derive(Clone)]
//! enum Action {
//!     ListRefunds,
//! }
//! struct User;
//! #[derive(Deserialize)]
//! struct Claims {
//!     user_id: String,
//! }
//! struct Users;
//! impl JwtCallerStore for Users {
//!     type Claims = Claims;
//!     type Identity = User;
//!     type Error = String;
//!     async fn find(&self, _claims: Claims) -> Result<Option<JwtCallerRecord<User>>, String> {
//!         unimplemented!("left out of this example")
//!     }
//! }
//! struct UserTokens {
//!     key: JwtVerificationKey,
//!     users: Users,
//! }
//! impl JwtAuthProfile for UserTokens {
//!     type Identity = User;
//!     type Store = Users;
//!     const NAME: &'static str = "dashboard user";
//!     fn verification_key(&self) -> &JwtVerificationKey {
//!         &self.key
//!     }
//!     fn store(&self) -> &Users {
//!         &self.users
//!     }
//! }
//!
//! fn list_refunds_route() -> AuthorizedRoute<UserTokens, Action> {
//!     AuthorizedRoute::new(Method::Get, "/refunds", Action::ListRefunds)
//! }
//!
//! async fn check_request(
//!     tokens: &UserTokens,
//!     presented_token: Option<&str>,
//! ) -> Result<VerifiedCaller<User>, JwtAuthenticationError<String>> {
//!     authenticate_jwt_request(&list_refunds_route(), tokens, presented_token).await
//! }
//! ```
//!
//! # `authenticate_jwt_request`: the wrong profile
//!
//! The route is declared for `UserTokens` and checked with `PartnerTokens`.
//!
//! ```compile_fail
//! use secure_api::caller::VerifiedCaller;
//! use secure_api::jwt::{
//!     authenticate_jwt_request, JwtAuthProfile, JwtAuthenticationError, JwtCallerRecord,
//!     JwtCallerStore, JwtVerificationKey,
//! };
//! use secure_api::route::{AuthenticatedRoute, Method};
//! use serde::Deserialize;
//!
//! struct User;
//! #[derive(Deserialize)]
//! struct Claims {
//!     user_id: String,
//! }
//! struct Users;
//! impl JwtCallerStore for Users {
//!     type Claims = Claims;
//!     type Identity = User;
//!     type Error = String;
//!     async fn find(&self, _claims: Claims) -> Result<Option<JwtCallerRecord<User>>, String> {
//!         unimplemented!("left out of this example")
//!     }
//! }
//! struct UserTokens {
//!     key: JwtVerificationKey,
//!     users: Users,
//! }
//! impl JwtAuthProfile for UserTokens {
//!     type Identity = User;
//!     type Store = Users;
//!     const NAME: &'static str = "dashboard user";
//!     fn verification_key(&self) -> &JwtVerificationKey {
//!         &self.key
//!     }
//!     fn store(&self) -> &Users {
//!         &self.users
//!     }
//! }
//! struct PartnerTokens {
//!     key: JwtVerificationKey,
//!     users: Users,
//! }
//! impl JwtAuthProfile for PartnerTokens {
//!     type Identity = User;
//!     type Store = Users;
//!     const NAME: &'static str = "partner service";
//!     fn verification_key(&self) -> &JwtVerificationKey {
//!         &self.key
//!     }
//!     fn store(&self) -> &Users {
//!         &self.users
//!     }
//! }
//!
//! fn own_profile_route() -> AuthenticatedRoute<UserTokens> {
//!     AuthenticatedRoute::new(Method::Get, "/user")
//! }
//!
//! async fn check_request(
//!     tokens: &PartnerTokens,
//!     presented_token: Option<&str>,
//! ) -> Result<VerifiedCaller<User>, JwtAuthenticationError<String>> {
//!     authenticate_jwt_request(&own_profile_route(), tokens, presented_token).await
//! }
//! ```
//!
//! # `JwtAuthProfile`: storage with another identity
//!
//! The profile says its tokens belong to a `User`, and its storage returns an
//! `Admin`. The fault is the line `type Store = Admins;`.
//!
//! ```compile_fail
//! use secure_api::jwt::{JwtAuthProfile, JwtCallerRecord, JwtCallerStore, JwtVerificationKey};
//! use serde::Deserialize;
//!
//! struct User;
//! struct Admin;
//! #[derive(Deserialize)]
//! struct Claims {
//!     user_id: String,
//! }
//! // This storage returns administrators.
//! struct Admins;
//! impl JwtCallerStore for Admins {
//!     type Claims = Claims;
//!     type Identity = Admin;
//!     type Error = String;
//!     async fn find(&self, _claims: Claims) -> Result<Option<JwtCallerRecord<Admin>>, String> {
//!         unimplemented!("left out of this example")
//!     }
//! }
//! struct UserTokens {
//!     key: JwtVerificationKey,
//!     admins: Admins,
//! }
//! impl JwtAuthProfile for UserTokens {
//!     type Identity = User;
//!     type Store = Admins;
//!     const NAME: &'static str = "dashboard user";
//!     fn verification_key(&self) -> &JwtVerificationKey {
//!         &self.key
//!     }
//!     fn store(&self) -> &Admins {
//!         &self.admins
//!     }
//! }
//! ```
