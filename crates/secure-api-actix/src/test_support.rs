//! Stand-ins shared by this crate's unit tests.

use secure_api::action::CallerPermissions;
use secure_api::api_key::{
    ApiKeyAuthProfile, ApiKeyFingerprint, ApiKeyFingerprinter, ApiKeyRecord, ApiKeyStore, Expiry,
    UnverifiedApiKey,
};
use secure_api::credential::CredentialStatus;

#[cfg(feature = "jwt")]
pub(crate) mod jwt;

/// The identity behind a key.
pub(crate) struct Merchant {
    pub(crate) id: &'static str,
}

/// What a route can ask for.
#[derive(Clone)]
pub(crate) enum Action {
    ReadAccount,
    CloseAccount,
}

/// A merchant may read an account and may not close one.
impl CallerPermissions for Merchant {
    type Action = Action;

    fn permits(&self, action: &Action) -> bool {
        match action {
            Action::ReadAccount => true,
            Action::CloseAccount => false,
        }
    }
}

/// Stand-in for a real algorithm: reverses the key's bytes. It is not
/// one-way, so it is only fit for tests.
pub(crate) struct ReversingFingerprinter;

impl ApiKeyFingerprinter for ReversingFingerprinter {
    fn fingerprint(&self, key: &UnverifiedApiKey) -> ApiKeyFingerprint {
        let reversed = key.expose_secret().bytes().rev().collect();
        ApiKeyFingerprint::from_bytes(reversed)
    }
}

/// Stand-in storage holding the key `dev_abc`, owned by `merchant_a`.
pub(crate) struct OneKeyStore;

impl ApiKeyStore for OneKeyStore {
    type Identity = Merchant;
    type Error = String;

    async fn find(
        &self,
        fingerprint: &ApiKeyFingerprint,
    ) -> Result<Option<ApiKeyRecord<Merchant>>, String> {
        if fingerprint.as_bytes() == b"cba_ved" {
            Ok(Some(ApiKeyRecord {
                identity: Merchant { id: "merchant_a" },
                expiry: Expiry::Never,
                status: CredentialStatus::Active,
            }))
        } else {
            Ok(None)
        }
    }
}

/// The profile an application would write for its merchants.
pub(crate) struct MerchantKeys {
    fingerprinter: ReversingFingerprinter,
    keys: OneKeyStore,
}

impl MerchantKeys {
    pub(crate) fn new() -> Self {
        Self {
            fingerprinter: ReversingFingerprinter,
            keys: OneKeyStore,
        }
    }
}

impl ApiKeyAuthProfile for MerchantKeys {
    type Identity = Merchant;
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
