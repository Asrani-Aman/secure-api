//! The stored form of an API key, and how a submitted key is turned into it.

use super::UnverifiedApiKey;

/// The form of an API key that the application keeps in its storage.
///
/// Applications store a one-way fingerprint of each key instead of the key
/// itself, so that reading the storage does not reveal usable keys.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApiKeyFingerprint(Vec<u8>);

impl ApiKeyFingerprint {
    /// Wraps the bytes an [`ApiKeyFingerprinter`] produced.
    pub fn from_bytes(bytes: Vec<u8>) -> Self {
        Self(bytes)
    }

    /// Returns the fingerprint bytes, for looking the key up in storage.
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

/// Turns a submitted API key into the fingerprint the application stores.
///
/// Each application implements this with the algorithm its stored keys
/// already use. The same key must always give the same fingerprint, and it
/// must not be practical to find a key from its fingerprint.
pub trait ApiKeyFingerprinter {
    /// Computes the fingerprint of `key`.
    fn fingerprint(&self, key: &UnverifiedApiKey) -> ApiKeyFingerprint;
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Stand-in for a real algorithm: reverses the key's bytes. It is not
    /// one-way, so it is only fit for tests.
    struct ReversingFingerprinter;

    impl ApiKeyFingerprinter for ReversingFingerprinter {
        fn fingerprint(&self, key: &UnverifiedApiKey) -> ApiKeyFingerprint {
            let reversed = key.expose_secret().bytes().rev().collect();
            ApiKeyFingerprint::from_bytes(reversed)
        }
    }

    #[test]
    fn fingerprinter_gives_the_same_fingerprint_for_the_same_key() {
        let first = UnverifiedApiKey::parse("dev_abc").unwrap();
        let second = UnverifiedApiKey::parse("dev_abc").unwrap();

        let fingerprint = ReversingFingerprinter.fingerprint(&first);
        assert_eq!(fingerprint.as_bytes(), b"cba_ved");
        assert_eq!(fingerprint, ReversingFingerprinter.fingerprint(&second));
    }

    #[test]
    fn fingerprinter_gives_different_fingerprints_for_different_keys() {
        let one = UnverifiedApiKey::parse("dev_abc").unwrap();
        let other = UnverifiedApiKey::parse("dev_abd").unwrap();

        assert_ne!(
            ReversingFingerprinter.fingerprint(&one),
            ReversingFingerprinter.fingerprint(&other)
        );
    }
}
