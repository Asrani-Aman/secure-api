//! Authentication by signed token (JWT). Behind the `jwt` feature.
//!
//! [`verify_jwt`] turns an [`UnverifiedJwt`] into a
//! [`VerifiedCaller`](crate::caller::VerifiedCaller). The application
//! supplies a [`JwtVerificationKey`], which the token's signature is checked
//! with, and a [`JwtCallerStore`], which finds the caller the token's claims
//! name and reports whether that caller may still use tokens. A
//! [`JwtAuthProfile`] groups the two for one kind of caller.
//! [`authorize_jwt_request`] runs a whole route policy: it verifies the token
//! and then checks the action the route declares.
//! [`authenticate_jwt_request`] is for a route that declares no action: it
//! verifies the token and stops there.

mod authenticate;
mod authorize;
mod compile_fail_tests;
mod key;
mod profile;
mod store;
#[cfg(test)]
mod test_support;
mod token;
mod verify;

pub use authenticate::{authenticate_jwt_request, JwtAuthenticationError};
pub use authorize::{authorize_jwt_request, JwtAuthorizationError};
pub use key::{JwtKeyError, JwtVerificationKey};
pub use profile::JwtAuthProfile;
pub use store::{JwtCallerRecord, JwtCallerStore};
pub use token::{JwtError, UnverifiedJwt};
pub use verify::{verify_jwt, JwtVerificationError};
