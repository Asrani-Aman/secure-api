//! One kind of caller that authenticates with an API key.

use super::{ApiKeyFingerprinter, ApiKeyStore};

/// Describes one kind of caller that authenticates with an API key: where
/// its key is in a request, how the key is fingerprinted, where its record
/// is stored, and what identity a verified key gives.
///
/// The application implements this once per kind of caller, on a struct that
/// owns the fingerprinter and the store. A service whose merchants and
/// administrators both use API keys has two implementations.
///
/// The trait only describes. It has no method that decides whether a key is
/// valid, so an implementation cannot skip or replace the check: that stays
/// in [`verify_api_key`](super::verify_api_key).
///
/// The storage must return the identity the profile declares. A profile for
/// merchants that looks keys up among administrators does not compile:
///
/// ```compile_fail
/// use secure_api::api_key::{
///     ApiKeyAuthProfile, ApiKeyFingerprint, ApiKeyFingerprinter, ApiKeyRecord, ApiKeyStore,
///     UnverifiedApiKey,
/// };
///
/// struct Merchant;
/// struct Admin;
///
/// struct KeyHasher;
///
/// impl ApiKeyFingerprinter for KeyHasher {
///     fn fingerprint(&self, _key: &UnverifiedApiKey) -> ApiKeyFingerprint {
///         unimplemented!("left out of this example")
///     }
/// }
///
/// // This table returns administrators.
/// struct AdminKeyTable;
///
/// impl ApiKeyStore for AdminKeyTable {
///     type Identity = Admin;
///     type Error = String;
///
///     async fn find(
///         &self,
///         _fingerprint: &ApiKeyFingerprint,
///     ) -> Result<Option<ApiKeyRecord<Admin>>, String> {
///         unimplemented!("left out of this example")
///     }
/// }
///
/// struct MerchantKeys {
///     hasher: KeyHasher,
///     table: AdminKeyTable,
/// }
///
/// impl ApiKeyAuthProfile for MerchantKeys {
///     type Identity = Merchant;
///     type Fingerprinter = KeyHasher;
///     type Store = AdminKeyTable;
///
///     const NAME: &'static str = "merchant";
///     const HEADER: &'static str = "api-key";
///
///     fn fingerprinter(&self) -> &KeyHasher {
///         &self.hasher
///     }
///
///     fn store(&self) -> &AdminKeyTable {
///         &self.table
///     }
/// }
/// ```
pub trait ApiKeyAuthProfile {
    /// Who a verified key belongs to.
    type Identity;

    /// How this kind of caller's keys are fingerprinted.
    type Fingerprinter: ApiKeyFingerprinter;

    /// Where this kind of caller's keys are stored. Its identity type must
    /// be this profile's [`Identity`](Self::Identity).
    type Store: ApiKeyStore<Identity = Self::Identity>;

    /// A short name for this kind of caller, for logs and route listings.
    const NAME: &'static str;

    /// The request header that carries the key.
    const HEADER: &'static str;

    /// The fingerprinter to use for a submitted key.
    fn fingerprinter(&self) -> &Self::Fingerprinter;

    /// The storage to look the fingerprint up in.
    fn store(&self) -> &Self::Store;
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::api_key::{
        verify_api_key, ApiKeyFingerprint, ApiKeyRecord, Expiry, UnverifiedApiKey,
    };
    use crate::caller::VerifiedCaller;
    use crate::test_support::run_ready;

    /// Stand-in for a real algorithm: reverses the key's bytes.
    struct ReversingFingerprinter;

    impl ApiKeyFingerprinter for ReversingFingerprinter {
        fn fingerprint(&self, key: &UnverifiedApiKey) -> ApiKeyFingerprint {
            let reversed = key.expose_secret().bytes().rev().collect();
            ApiKeyFingerprint::from_bytes(reversed)
        }
    }

    /// Stand-in storage holding the key `dev_abc`, owned by `merchant_a`.
    struct OneKeyStore;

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
                    expiry: Expiry::Never,
                }))
            } else {
                Ok(None)
            }
        }
    }

    /// The profile an application would write for its merchants.
    struct MerchantKeys {
        fingerprinter: ReversingFingerprinter,
        keys: OneKeyStore,
    }

    impl ApiKeyAuthProfile for MerchantKeys {
        type Identity = String;
        type Fingerprinter = ReversingFingerprinter;
        type Store = OneKeyStore;

        const NAME: &'static str = "merchant";
        const HEADER: &'static str = "api-key";

        fn fingerprinter(&self) -> &ReversingFingerprinter {
            &self.fingerprinter
        }

        fn store(&self) -> &OneKeyStore {
            &self.keys
        }
    }

    /// Verifies `key` knowing nothing about the caller kind except that it
    /// has a profile, which is how library code will use the trait.
    async fn verify_through<P: ApiKeyAuthProfile>(
        profile: &P,
        key: &UnverifiedApiKey,
    ) -> Option<VerifiedCaller<P::Identity>> {
        verify_api_key(key, profile.fingerprinter(), profile.store())
            .await
            .ok()
    }

    #[test]
    fn a_profile_provides_everything_needed_to_verify_a_key() {
        let merchants = MerchantKeys {
            fingerprinter: ReversingFingerprinter,
            keys: OneKeyStore,
        };
        let key = UnverifiedApiKey::parse("dev_abc").unwrap();

        let caller = run_ready(verify_through(&merchants, &key)).unwrap();

        assert_eq!(caller.identity(), "merchant_a");
        assert_eq!(MerchantKeys::NAME, "merchant");
        assert_eq!(MerchantKeys::HEADER, "api-key");
    }
}
