//! The key a service checks token signatures with.

use std::fmt;

use jsonwebtoken::{Algorithm, DecodingKey};

/// Shortest HS256 secret accepted, in bytes: the size of a SHA-256 output.
const MIN_HS256_SECRET_LEN: usize = 32;

/// Why a verification key could not be built.
///
/// More reasons may be added later, so a `match` on this type outside this
/// crate needs a `_` arm.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum JwtKeyError {
    /// The HS256 secret was shorter than 32 bytes.
    SecretTooShort,
}

impl fmt::Display for JwtKeyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::SecretTooShort => write!(
                f,
                "HS256 secret is shorter than {MIN_HS256_SECRET_LEN} bytes"
            ),
        }
    }
}

impl std::error::Error for JwtKeyError {}

/// The key token signatures are checked with, and the one algorithm it is
/// for.
///
/// The algorithm is fixed when the key is built. It is never taken from a
/// token, so a token cannot choose how it is checked.
pub struct JwtVerificationKey {
    algorithm: Algorithm,
    key: DecodingKey,
}

impl JwtVerificationKey {
    /// A key for HS256 (HMAC with SHA-256): the service that signs tokens
    /// and the service that checks them hold the same secret.
    ///
    /// The secret must be at least 32 bytes, as RFC 7518 section 3.2
    /// requires for HS256.
    pub fn hs256(secret: &[u8]) -> Result<Self, JwtKeyError> {
        if secret.len() < MIN_HS256_SECRET_LEN {
            return Err(JwtKeyError::SecretTooShort);
        }
        // The library refuses only an empty secret, and the check above has
        // already refused that.
        let key = DecodingKey::from_secret(secret).map_err(|_| JwtKeyError::SecretTooShort)?;
        Ok(Self {
            algorithm: Algorithm::HS256,
            key,
        })
    }

    pub(super) fn algorithm(&self) -> Algorithm {
        self.algorithm
    }

    pub(super) fn decoding_key(&self) -> &DecodingKey {
        &self.key
    }
}

impl fmt::Debug for JwtVerificationKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "JwtVerificationKey({:?}, <redacted>)", self.algorithm)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_a_32_byte_secret_and_rejects_31_bytes() {
        assert!(JwtVerificationKey::hs256(&[7; 32]).is_ok());
        assert_eq!(
            JwtVerificationKey::hs256(&[7; 31]).unwrap_err(),
            JwtKeyError::SecretTooShort
        );
    }

    #[test]
    fn debug_output_does_not_contain_the_secret() {
        let key = JwtVerificationKey::hs256(b"0123456789abcdef0123456789abcdef").unwrap();
        assert_eq!(format!("{key:?}"), "JwtVerificationKey(HS256, <redacted>)");
    }
}
