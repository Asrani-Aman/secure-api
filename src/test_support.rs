//! Helpers shared by this crate's unit tests.

use std::future::Future;
use std::pin::pin;
use std::task::{Context, Poll, Waker};

use crate::api_key::{
    ApiKeyAuthProfile, ApiKeyFingerprint, ApiKeyFingerprinter, ApiKeyRecord, ApiKeyStore, Expiry,
    UnverifiedApiKey,
};
use crate::credential::CredentialStatus;

/// Runs a future that finishes without waiting, and returns its output.
pub(crate) fn run_ready<F: Future>(future: F) -> F::Output {
    let mut future = pin!(future);
    let mut context = Context::from_waker(Waker::noop());
    match future.as_mut().poll(&mut context) {
        Poll::Ready(output) => output,
        Poll::Pending => panic!("the future waited, which these tests do not support"),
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
                status: CredentialStatus::Active,
            }))
        } else {
            Ok(None)
        }
    }
}

/// The profile an application would write for its merchants, built from the
/// two stand-ins above.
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
