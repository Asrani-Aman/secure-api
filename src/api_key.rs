//! Authentication by API key.
//!
//! [`verify_api_key`] turns an [`UnverifiedApiKey`] into a
//! [`VerifiedCaller`](crate::caller::VerifiedCaller). The application supplies
//! an [`ApiKeyFingerprinter`] and an [`ApiKeyStore`]. An [`ApiKeyAuthProfile`]
//! groups the two for one kind of caller.
//! [`authorize_api_key_request`] runs a whole route policy: it verifies the
//! key and then checks the action the route declares.
//! [`authenticate_api_key_request`] is for a route that declares no action:
//! it verifies the key and stops there.

mod authenticate;
mod authorize;
#[cfg(feature = "blake3")]
mod blake3_fingerprint;
mod compile_fail_tests;
mod fingerprint;
mod key;
mod profile;
mod store;
mod verify;

pub use authenticate::{authenticate_api_key_request, ApiKeyAuthenticationError};
pub use authorize::{authorize_api_key_request, ApiKeyAuthorizationError};
#[cfg(feature = "blake3")]
pub use blake3_fingerprint::Blake3Fingerprinter;
pub use fingerprint::{ApiKeyFingerprint, ApiKeyFingerprinter};
pub use key::{ApiKeyError, UnverifiedApiKey};
pub use profile::ApiKeyAuthProfile;
pub use store::{ApiKeyRecord, ApiKeyStore, Expiry};
pub use verify::{verify_api_key, ApiKeyVerificationError};
