//! What the application's storage must provide so API keys can be verified.

use std::future::Future;
use std::time::SystemTime;

use super::ApiKeyFingerprint;
use crate::credential::CredentialStatus;

/// When an API key stops being valid.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Expiry {
    /// The key has no expiry time.
    Never,
    /// The key is valid before this moment and invalid from it onwards.
    At(SystemTime),
}

/// What the application's storage holds about one API key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApiKeyRecord<I> {
    /// The identity the key belongs to.
    pub identity: I,
    /// When the key stops being valid.
    pub expiry: Expiry,
    /// Whether the key may still be used. Storage that deletes revoked keys
    /// writes [`CredentialStatus::Active`] here.
    pub status: CredentialStatus,
}

/// Finds API-key records in the application's storage.
///
/// The application implements this over its database or cache. It receives
/// only the fingerprint, never the key the caller submitted.
pub trait ApiKeyStore {
    /// The application's identity type: who a key belongs to.
    type Identity;

    /// What the storage reports when a lookup cannot be completed.
    type Error;

    /// Finds the record stored under `fingerprint`.
    ///
    /// Returns `Ok(None)` when no key has that fingerprint, and `Err` only
    /// when the lookup itself failed, for example because the database is
    /// unreachable. A key that is stored but expired or revoked is returned
    /// like any other: the record says so, and
    /// [`verify_api_key`](super::verify_api_key) rejects it. An
    /// implementation can write this as an `async fn`.
    fn find(
        &self,
        fingerprint: &ApiKeyFingerprint,
    ) -> impl Future<Output = Result<Option<ApiKeyRecord<Self::Identity>>, Self::Error>> + Send;
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::run_ready;

    /// Stand-in storage holding at most one key, owned by a named merchant.
    struct OneKeyStore {
        fingerprint: ApiKeyFingerprint,
        merchant_name: String,
    }

    impl ApiKeyStore for OneKeyStore {
        type Identity = String;
        type Error = String;

        async fn find(
            &self,
            fingerprint: &ApiKeyFingerprint,
        ) -> Result<Option<ApiKeyRecord<String>>, String> {
            if fingerprint == &self.fingerprint {
                Ok(Some(ApiKeyRecord {
                    identity: self.merchant_name.clone(),
                    expiry: Expiry::Never,
                    status: CredentialStatus::Active,
                }))
            } else {
                Ok(None)
            }
        }
    }

    /// Stand-in storage whose every lookup fails.
    struct BrokenStore;

    impl ApiKeyStore for BrokenStore {
        type Identity = String;
        type Error = String;

        async fn find(
            &self,
            _fingerprint: &ApiKeyFingerprint,
        ) -> Result<Option<ApiKeyRecord<String>>, String> {
            Err("database unreachable".to_owned())
        }
    }

    fn one_key_store() -> OneKeyStore {
        OneKeyStore {
            fingerprint: ApiKeyFingerprint::from_bytes(vec![1, 2, 3]),
            merchant_name: "merchant_a".to_owned(),
        }
    }

    #[test]
    fn finds_the_record_stored_under_a_fingerprint() {
        let known = ApiKeyFingerprint::from_bytes(vec![1, 2, 3]);

        let found = run_ready(one_key_store().find(&known));

        assert_eq!(
            found,
            Ok(Some(ApiKeyRecord {
                identity: "merchant_a".to_owned(),
                expiry: Expiry::Never,
                status: CredentialStatus::Active,
            }))
        );
    }

    #[test]
    fn reports_an_unknown_fingerprint_as_absent_not_as_an_error() {
        let unknown = ApiKeyFingerprint::from_bytes(vec![9, 9, 9]);

        let found = run_ready(one_key_store().find(&unknown));

        assert_eq!(found, Ok(None));
    }

    #[test]
    fn reports_a_failed_lookup_as_an_error_not_as_absent() {
        let any = ApiKeyFingerprint::from_bytes(vec![1, 2, 3]);

        let found = run_ready(BrokenStore.find(&any));

        assert_eq!(found, Err("database unreachable".to_owned()));
    }
}
