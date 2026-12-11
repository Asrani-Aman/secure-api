//! Framework-independent API authentication and authorization.

pub mod action;
pub mod api_key;
pub mod caller;
pub mod credential;
#[cfg(feature = "jwt")]
pub mod jwt;
pub mod resource;
pub mod route;

#[cfg(test)]
mod test_support;
