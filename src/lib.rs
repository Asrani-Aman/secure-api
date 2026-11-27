//! Framework-independent API authentication and authorization.

pub mod api_key;
pub mod caller;
pub mod ids;

#[cfg(test)]
mod test_support;
