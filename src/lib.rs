//! Framework-independent API authentication and authorization.

pub mod action;
pub mod api_key;
pub mod caller;
pub mod credential;
pub mod ids;
pub mod resource;
pub mod route;

#[cfg(test)]
mod test_support;
