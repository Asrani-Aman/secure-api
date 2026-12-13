//! Authentication by signed token (JWT). Behind the `jwt` feature.
//!
//! [`verify_jwt`] turns an [`UnverifiedJwt`] into a
//! [`VerifiedCaller`](crate::caller::VerifiedCaller). The application
//! supplies a [`JwtVerificationKey`], which the token's signature is checked
//! with, and a [`JwtCallerStore`], which finds the caller the token's claims
//! name and reports whether that caller may still use tokens.
//!
//! This module is being built. It has no profile and no route check yet.

mod key;
mod store;
mod token;
mod verify;

pub use key::{JwtKeyError, JwtVerificationKey};
pub use store::{JwtCallerRecord, JwtCallerStore};
pub use token::{JwtError, UnverifiedJwt};
pub use verify::{verify_jwt, JwtVerificationError};
