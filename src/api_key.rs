//! The API key a request presents, before anything has checked it.

pub mod store;

use std::fmt;

/// Longest API key accepted, in bytes.
const MAX_API_KEY_LEN: usize = 256;

/// Why a string was rejected as an API key.
///
/// The variants carry no part of the rejected input, because the input may be
/// a real key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ApiKeyError {
    /// The input was empty.
    Empty,
    /// The input was longer than 256 bytes.
    TooLong,
    /// The input contained a byte that is not a visible ASCII character.
    InvalidCharacter,
}

impl fmt::Display for ApiKeyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Empty => write!(f, "API key is empty"),
            Self::TooLong => write!(f, "API key is longer than {MAX_API_KEY_LEN} bytes"),
            Self::InvalidCharacter => write!(f, "API key contains an invalid character"),
        }
    }
}

impl std::error::Error for ApiKeyError {}

/// An API key taken from a request. Nothing has verified it yet.
///
/// Holding this value proves only that the text has an acceptable shape. It
/// says nothing about whether the key exists or whom it belongs to.
pub struct UnverifiedApiKey(String);

impl UnverifiedApiKey {
    /// Checks the shape of `input` and wraps it as an unverified API key.
    pub fn parse(input: &str) -> Result<Self, ApiKeyError> {
        if input.is_empty() {
            return Err(ApiKeyError::Empty);
        }
        if input.len() > MAX_API_KEY_LEN {
            return Err(ApiKeyError::TooLong);
        }
        if !input.bytes().all(|b| b.is_ascii_graphic()) {
            return Err(ApiKeyError::InvalidCharacter);
        }
        Ok(Self(input.to_owned()))
    }

    /// Returns the secret key text. Call this only to verify the key.
    pub fn expose_secret(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for UnverifiedApiKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "UnverifiedApiKey(<redacted>)")
    }
}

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

    #[test]
    fn accepts_a_key_and_exposes_it_only_on_request() {
        let key = UnverifiedApiKey::parse("dev_abc123XYZ").unwrap();
        assert_eq!(key.expose_secret(), "dev_abc123XYZ");
    }

    #[test]
    fn debug_output_does_not_contain_the_key() {
        let key = UnverifiedApiKey::parse("dev_abc123XYZ").unwrap();
        assert_eq!(format!("{key:?}"), "UnverifiedApiKey(<redacted>)");
    }

    #[test]
    fn rejects_empty_input() {
        assert_eq!(UnverifiedApiKey::parse("").unwrap_err(), ApiKeyError::Empty);
    }

    #[test]
    fn accepts_256_bytes_and_rejects_257() {
        let at_limit = "a".repeat(256);
        let over_limit = "a".repeat(257);

        assert!(UnverifiedApiKey::parse(&at_limit).is_ok());
        assert_eq!(
            UnverifiedApiKey::parse(&over_limit).unwrap_err(),
            ApiKeyError::TooLong
        );
    }

    #[test]
    fn rejects_whitespace_control_and_non_ascii_characters() {
        for input in ["dev key", " dev_key", "dev_key\n", "dev\0key", "cl\u{e9}"] {
            assert_eq!(
                UnverifiedApiKey::parse(input).unwrap_err(),
                ApiKeyError::InvalidCharacter
            );
        }
    }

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
