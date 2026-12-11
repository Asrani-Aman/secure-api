//! Authentication by signed token (JWT). Behind the `jwt` feature.
//!
//! This module is being built. So far it has only [`UnverifiedJwt`]: the
//! token a request presents, before its signature is checked. Nothing here
//! verifies a token yet.

mod token;

pub use token::{JwtError, UnverifiedJwt};
