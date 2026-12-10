//! Turning an unverified API key into a verified caller.

use std::fmt;
use std::time::SystemTime;

use super::{ApiKeyFingerprinter, ApiKeyStore, Expiry, UnverifiedApiKey};
use crate::caller::VerifiedCaller;
use crate::credential::CredentialStatus;

/// Why an API key was not accepted.
///
/// `E` is the storage's error type. Tell the caller of the API no more than
/// "unauthorized" for [`Self::UnknownKey`], [`Self::Revoked`] and
/// [`Self::Expired`]; the difference between them is for the application's
/// own logs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ApiKeyVerificationError<E> {
    /// No stored key has this key's fingerprint.
    UnknownKey,
    /// The key exists but its storage reports it as revoked.
    Revoked,
    /// The key exists but its expiry time has been reached.
    Expired,
    /// The storage lookup failed, so the key could not be checked.
    Store(E),
}

impl<E: fmt::Display> fmt::Display for ApiKeyVerificationError<E> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnknownKey => write!(f, "API key is not known"),
            Self::Revoked => write!(f, "API key has been revoked"),
            Self::Expired => write!(f, "API key has expired"),
            Self::Store(error) => write!(f, "API key lookup failed: {error}"),
        }
    }
}

impl<E: fmt::Debug + fmt::Display> std::error::Error for ApiKeyVerificationError<E> {}

/// Verifies `key` and returns the caller it belongs to.
///
/// The key is fingerprinted and its record is looked up in `store`. The
/// record's status must be active, and its expiry is compared with the
/// current time. This is the only way to obtain a [`VerifiedCaller`] from an
/// API key.
pub async fn verify_api_key<F, S>(
    key: &UnverifiedApiKey,
    fingerprinter: &F,
    store: &S,
) -> Result<VerifiedCaller<S::Identity>, ApiKeyVerificationError<S::Error>>
where
    F: ApiKeyFingerprinter,
    S: ApiKeyStore,
{
    verify_api_key_at(key, fingerprinter, store, SystemTime::now()).await
}

/// Does the work of [`verify_api_key`] with the current time passed in, so
/// that tests can choose it.
async fn verify_api_key_at<F, S>(
    key: &UnverifiedApiKey,
    fingerprinter: &F,
    store: &S,
    now: SystemTime,
) -> Result<VerifiedCaller<S::Identity>, ApiKeyVerificationError<S::Error>>
where
    F: ApiKeyFingerprinter,
    S: ApiKeyStore,
{
    let fingerprint = fingerprinter.fingerprint(key);

    let record = store
        .find(&fingerprint)
        .await
        .map_err(ApiKeyVerificationError::Store)?
        .ok_or(ApiKeyVerificationError::UnknownKey)?;

    match record.status {
        CredentialStatus::Active => {}
        CredentialStatus::Revoked => return Err(ApiKeyVerificationError::Revoked),
    }

    match record.expiry {
        Expiry::Never => {}
        Expiry::At(expires_at) => {
            if now >= expires_at {
                return Err(ApiKeyVerificationError::Expired);
            }
        }
    }

    Ok(VerifiedCaller::new(record.identity))
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;
    use crate::api_key::{ApiKeyFingerprint, ApiKeyRecord};
    use crate::test_support::{run_ready, ReversingFingerprinter};

    /// Stand-in storage holding the key `dev_abc`, owned by `merchant_a`.
    struct OneKeyStore {
        expiry: Expiry,
        status: CredentialStatus,
    }

    impl ApiKeyStore for OneKeyStore {
        type Identity = String;
        type Error = String;

        async fn find(
            &self,
            fingerprint: &ApiKeyFingerprint,
        ) -> Result<Option<ApiKeyRecord<String>>, String> {
            if fingerprint.as_bytes() == b"cba_ved" {
                Ok(Some(ApiKeyRecord {
                    identity: "merchant_a".to_owned(),
                    expiry: self.expiry.clone(),
                    status: self.status,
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

    fn key(text: &str) -> UnverifiedApiKey {
        UnverifiedApiKey::parse(text).unwrap()
    }

    /// A fixed moment to use as "now": one million seconds after 1970.
    fn noon() -> SystemTime {
        SystemTime::UNIX_EPOCH + Duration::from_secs(1_000_000)
    }

    #[test]
    fn a_stored_key_gives_the_caller_it_belongs_to() {
        let store = OneKeyStore {
            expiry: Expiry::Never,
            status: CredentialStatus::Active,
        };

        let caller = run_ready(verify_api_key_at(
            &key("dev_abc"),
            &ReversingFingerprinter,
            &store,
            noon(),
        ))
        .unwrap();

        assert_eq!(caller.identity(), "merchant_a");
    }

    #[test]
    fn a_key_that_is_not_stored_is_rejected() {
        let store = OneKeyStore {
            expiry: Expiry::Never,
            status: CredentialStatus::Active,
        };

        let error = run_ready(verify_api_key_at(
            &key("dev_abd"),
            &ReversingFingerprinter,
            &store,
            noon(),
        ))
        .unwrap_err();

        assert_eq!(error, ApiKeyVerificationError::UnknownKey);
    }

    #[test]
    fn a_key_is_valid_before_its_expiry_and_rejected_from_it_onwards() {
        let store = OneKeyStore {
            expiry: Expiry::At(noon()),
            status: CredentialStatus::Active,
        };
        let one_second = Duration::from_secs(1);
        let verify_at = |now| {
            run_ready(verify_api_key_at(
                &key("dev_abc"),
                &ReversingFingerprinter,
                &store,
                now,
            ))
        };

        assert!(verify_at(noon() - one_second).is_ok());
        assert_eq!(
            verify_at(noon()).unwrap_err(),
            ApiKeyVerificationError::Expired
        );
        assert_eq!(
            verify_at(noon() + one_second).unwrap_err(),
            ApiKeyVerificationError::Expired
        );
    }

    #[test]
    fn a_revoked_key_is_rejected_whether_or_not_it_has_expired() {
        let verify_revoked = |expiry| {
            let store = OneKeyStore {
                expiry,
                status: CredentialStatus::Revoked,
            };
            run_ready(verify_api_key_at(
                &key("dev_abc"),
                &ReversingFingerprinter,
                &store,
                noon(),
            ))
        };

        assert_eq!(
            verify_revoked(Expiry::Never).unwrap_err(),
            ApiKeyVerificationError::Revoked
        );
        assert_eq!(
            verify_revoked(Expiry::At(SystemTime::UNIX_EPOCH)).unwrap_err(),
            ApiKeyVerificationError::Revoked
        );
    }

    #[test]
    fn a_failed_lookup_is_reported_as_a_storage_error() {
        let error = run_ready(verify_api_key_at(
            &key("dev_abc"),
            &ReversingFingerprinter,
            &BrokenStore,
            noon(),
        ))
        .unwrap_err();

        assert_eq!(
            error,
            ApiKeyVerificationError::Store("database unreachable".to_owned())
        );
    }

    #[test]
    fn the_public_function_uses_the_real_clock() {
        let long_expired = OneKeyStore {
            expiry: Expiry::At(SystemTime::UNIX_EPOCH),
            status: CredentialStatus::Active,
        };
        let never_expires = OneKeyStore {
            expiry: Expiry::Never,
            status: CredentialStatus::Active,
        };

        let expired = run_ready(verify_api_key(
            &key("dev_abc"),
            &ReversingFingerprinter,
            &long_expired,
        ));
        let valid = run_ready(verify_api_key(
            &key("dev_abc"),
            &ReversingFingerprinter,
            &never_expires,
        ));

        assert_eq!(expired.unwrap_err(), ApiKeyVerificationError::Expired);
        assert_eq!(valid.unwrap().identity(), "merchant_a");
    }
}
