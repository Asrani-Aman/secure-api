//! Authentication by API key.
//!
//! [`verify_api_key`] turns an [`UnverifiedApiKey`] into a
//! [`VerifiedCaller`](crate::caller::VerifiedCaller). The application supplies
//! an [`ApiKeyFingerprinter`] and an [`ApiKeyStore`].

mod fingerprint;
mod key;
mod store;
mod verify;

pub use fingerprint::{ApiKeyFingerprint, ApiKeyFingerprinter};
pub use key::{ApiKeyError, UnverifiedApiKey};
pub use store::{ApiKeyRecord, ApiKeyStore, Expiry};
pub use verify::{verify_api_key, ApiKeyVerificationError};
