//! Framework-independent API authentication and authorization.

pub mod action;
pub mod api_key;
pub mod caller;
pub mod ids;
pub mod resource;

#[cfg(test)]
mod test_support;
