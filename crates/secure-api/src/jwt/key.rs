//! The key a service checks token signatures with.

use std::fmt;
use std::time::Duration;

use jsonwebtoken::{Algorithm, DecodingKey};

/// Shortest HS256 secret accepted, in bytes: the size of a SHA-256 output.
const MIN_HS256_SECRET_LEN: usize = 32;

/// Longest expiry leeway accepted, in seconds.
const MAX_EXPIRY_LEEWAY_SECS: u64 = 300;

/// Why a verification key could not be built.
///
/// More reasons may be added later, so a `match` on this type outside this
/// crate needs a `_` arm.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum JwtKeyError {
    /// The HS256 secret was shorter than 32 bytes.
    SecretTooShort,
    /// The expiry leeway was longer than 300 seconds.
    LeewayTooLong,
}

impl fmt::Display for JwtKeyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::SecretTooShort => write!(
                f,
                "HS256 secret is shorter than {MIN_HS256_SECRET_LEN} bytes"
            ),
            Self::LeewayTooLong => write!(
                f,
                "expiry leeway is longer than {MAX_EXPIRY_LEEWAY_SECS} seconds"
            ),
        }
    }
}

impl std::error::Error for JwtKeyError {}

/// The key token signatures are checked with, the one algorithm it is for,
/// and how long after its expiry time a token is still accepted.
///
/// The algorithm is fixed when the key is built. It is never taken from a
/// token, so a token cannot choose how it is checked.
pub struct JwtVerificationKey {
    algorithm: Algorithm,
    key: DecodingKey,
    expiry_leeway_secs: u64,
}

impl JwtVerificationKey {
    /// A key for HS256 (HMAC with SHA-256): the service that signs tokens
    /// and the service that checks them hold the same secret.
    ///
    /// The secret must be at least 32 bytes, as RFC 7518 section 3.2
    /// requires for HS256. The key has no expiry leeway: see
    /// [`Self::with_expiry_leeway`].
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
            expiry_leeway_secs: 0,
        })
    }

    /// Accepts a token for `leeway` after its expiry time, for a service
    /// whose clock may be behind the clock of the service that issued the
    /// token.
    ///
    /// Without this call a token is refused from its expiry time onwards.
    /// The leeway is counted in whole seconds, any part of a second is
    /// dropped, and it can be at most 300 seconds.
    pub fn with_expiry_leeway(mut self, leeway: Duration) -> Result<Self, JwtKeyError> {
        if leeway.as_secs() > MAX_EXPIRY_LEEWAY_SECS {
            return Err(JwtKeyError::LeewayTooLong);
        }
        self.expiry_leeway_secs = leeway.as_secs();
        Ok(self)
    }

    pub(super) fn algorithm(&self) -> Algorithm {
        self.algorithm
    }

    pub(super) fn decoding_key(&self) -> &DecodingKey {
        &self.key
    }

    pub(super) fn expiry_leeway_secs(&self) -> u64 {
        self.expiry_leeway_secs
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
    fn accepts_a_leeway_of_300_seconds_and_rejects_301() {
        let with_leeway = |seconds| {
            JwtVerificationKey::hs256(&[7; 32])
                .unwrap()
                .with_expiry_leeway(Duration::from_secs(seconds))
        };

        assert!(with_leeway(300).is_ok());
        assert_eq!(with_leeway(301).unwrap_err(), JwtKeyError::LeewayTooLong);
    }

    #[test]
    fn debug_output_does_not_contain_the_secret() {
        let key = JwtVerificationKey::hs256(b"0123456789abcdef0123456789abcdef").unwrap();
        assert_eq!(format!("{key:?}"), "JwtVerificationKey(HS256, <redacted>)");
    }
}
