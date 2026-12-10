//! A ready-made fingerprinter using BLAKE3 keyed hashing.

use std::fmt;

use super::{ApiKeyFingerprint, ApiKeyFingerprinter, UnverifiedApiKey};

/// Fingerprints API keys with BLAKE3 keyed hashing.
///
/// The fingerprint is the 32-byte BLAKE3 keyed hash of the API key's text,
/// under a secret that only the server knows. Without that secret, someone
/// who reads the stored fingerprints cannot test guesses against them.
///
/// Available with the `blake3` Cargo feature.
pub struct Blake3Fingerprinter {
    secret: [u8; 32],
}

impl Blake3Fingerprinter {
    /// Creates a fingerprinter that hashes under `secret`.
    ///
    /// Generate the secret randomly once, keep it out of source control, and
    /// use the same one for as long as the stored fingerprints must match.
    pub fn new(secret: [u8; 32]) -> Self {
        Self { secret }
    }
}

impl fmt::Debug for Blake3Fingerprinter {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Blake3Fingerprinter(<redacted>)")
    }
}

impl ApiKeyFingerprinter for Blake3Fingerprinter {
    fn fingerprint(&self, key: &UnverifiedApiKey) -> ApiKeyFingerprint {
        let hash = blake3::keyed_hash(&self.secret, key.expose_secret().as_bytes());
        ApiKeyFingerprint::from_bytes(hash.as_bytes().to_vec())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The key used by the official BLAKE3 test vectors.
    const SECRET: &[u8; 32] = b"whats the Elvish word for friend";

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|byte| format!("{byte:02x}")).collect()
    }

    fn fingerprint_hex(secret: &[u8; 32], key: &str) -> String {
        let key = UnverifiedApiKey::parse(key).unwrap();
        hex(Blake3Fingerprinter::new(*secret)
            .fingerprint(&key)
            .as_bytes())
    }

    /// Checks the library against the official test vector for the one-byte
    /// input `00` (`test_vectors/test_vectors.json` in the BLAKE3 repository).
    #[test]
    fn the_library_matches_an_official_keyed_hash_test_vector() {
        let hash = blake3::keyed_hash(SECRET, &[0]);

        assert_eq!(
            hex(hash.as_bytes()),
            "6d7878dfff2f485635d39013278ae14f1454b8c0a3a2d34bc1ab38228a80c95b"
        );
    }

    #[test]
    fn the_fingerprint_of_a_known_key_does_not_change() {
        assert_eq!(
            fingerprint_hex(SECRET, "dev_abc"),
            "d1a3680e826fad6efa6b9900b6d7fcd6344f064a17964a666f0df63a5b122c72"
        );
    }

    #[test]
    fn the_fingerprint_is_32_bytes() {
        let key = UnverifiedApiKey::parse("dev_abc").unwrap();
        let fingerprint = Blake3Fingerprinter::new(*SECRET).fingerprint(&key);

        assert_eq!(fingerprint.as_bytes().len(), 32);
    }

    #[test]
    fn different_keys_give_different_fingerprints() {
        assert_ne!(
            fingerprint_hex(SECRET, "dev_abc"),
            fingerprint_hex(SECRET, "dev_abd")
        );
    }

    #[test]
    fn a_different_secret_gives_a_different_fingerprint() {
        let other_secret = [7u8; 32];

        assert_ne!(
            fingerprint_hex(SECRET, "dev_abc"),
            fingerprint_hex(&other_secret, "dev_abc")
        );
    }

    #[test]
    fn debug_output_hides_the_secret() {
        let shown = format!("{:?}", Blake3Fingerprinter::new(*SECRET));

        assert_eq!(shown, "Blake3Fingerprinter(<redacted>)");
    }
}
