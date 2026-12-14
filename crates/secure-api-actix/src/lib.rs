//! Actix Web adapter for `secure-api`.
//!
//! [`Routes`] collects a service's routes, each with its `secure-api`
//! declaration and its handler, and then registers them with Actix Web. The
//! method and the path come from the declaration, so a handler is served
//! exactly where its policy says. For a route that needs a credential, the
//! check runs before the handler.
//!
//! A route that needs a credential is added together with a
//! [`RequestCredential`]: a value that says how a request presents the
//! credential and holds the profile it is checked with. [`ApiKeyHeader`] is
//! the one for API keys. `BearerToken` is the one for signed tokens, and is
//! behind the `jwt` feature.

mod api_key_header;
mod authenticated;
mod authorized;
mod authorized_resource;
#[cfg(feature = "jwt")]
mod bearer_token;
mod compile_fail_tests;
mod credential;
mod header_text;
mod method;
mod public;
mod routes;
#[cfg(test)]
mod test_support;

pub use api_key_header::ApiKeyHeader;
#[cfg(feature = "jwt")]
pub use bearer_token::BearerToken;
pub use credential::RequestCredential;
pub use routes::Routes;
