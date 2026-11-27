//! Authentication by API key.
//!
//! [`verify_api_key`] turns an [`UnverifiedApiKey`] into a
//! [`VerifiedCaller`](crate::caller::VerifiedCaller). The application supplies
//! an [`ApiKeyFingerprinter`] and an [`ApiKeyStore`].
//! [`authorize_api_key_request`] runs a whole route policy: it verifies the
//! key and then checks the action the route declares.

mod authorize;
mod fingerprint;
mod key;
mod store;
mod verify;

pub use authorize::{authorize_api_key_request, ApiKeyRequestError};
pub use fingerprint::{ApiKeyFingerprint, ApiKeyFingerprinter};
pub use key::{ApiKeyError, UnverifiedApiKey};
pub use store::{ApiKeyRecord, ApiKeyStore, Expiry};
pub use verify::{verify_api_key, ApiKeyVerificationError};
