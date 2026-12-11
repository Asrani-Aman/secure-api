//! The signed token (JWT) a request presents, before anything has checked it.

use std::fmt;

/// Longest token accepted, in bytes.
const MAX_JWT_LEN: usize = 8192;

/// Why a string was rejected as a signed token.
///
/// The variants carry no part of the rejected input, because the input may be
/// a real token.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum JwtError {
    /// The input was empty.
    Empty,
    /// The input was longer than 8192 bytes.
    TooLong,
    /// The input contained a byte that is not a letter, a digit, `-`, `_` or
    /// the `.` between the parts.
    InvalidCharacter,
    /// The input was not three parts with a `.` between them, or one of the
    /// parts was empty.
    NotThreeParts,
}

impl fmt::Display for JwtError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Empty => write!(f, "token is empty"),
            Self::TooLong => write!(f, "token is longer than {MAX_JWT_LEN} bytes"),
            Self::InvalidCharacter => write!(f, "token contains an invalid character"),
            Self::NotThreeParts => write!(f, "token is not three parts separated by dots"),
        }
    }
}

impl std::error::Error for JwtError {}

/// A signed token taken from a request. Nothing has verified it yet.
///
/// Holding this value proves only that the text has the shape of a signed
/// token: a header, a payload and a signature, each in the base64url
/// alphabet, with a `.` between them. The signature has not been checked, so
/// the text may be forged.
///
/// The type has no method that reads the header or the payload. What an
/// unchecked token claims must not be used for anything.
pub struct UnverifiedJwt(String);

impl UnverifiedJwt {
    /// Checks the shape of `input` and wraps it as an unverified token.
    ///
    /// Pass the token alone. A prefix such as `Bearer ` and any surrounding
    /// space are rejected as invalid characters.
    pub fn parse(input: &str) -> Result<Self, JwtError> {
        if input.is_empty() {
            return Err(JwtError::Empty);
        }
        if input.len() > MAX_JWT_LEN {
            return Err(JwtError::TooLong);
        }
        if !input.bytes().all(is_token_byte) {
            return Err(JwtError::InvalidCharacter);
        }
        // An empty third part is refused here too: that is the form of a
        // token with no signature.
        if input.split('.').count() != 3 || input.split('.').any(str::is_empty) {
            return Err(JwtError::NotThreeParts);
        }
        Ok(Self(input.to_owned()))
    }

    /// Returns the token text. Whoever holds it can act as the caller until
    /// the token expires. Call this only to verify the token.
    pub fn expose_secret(&self) -> &str {
        &self.0
    }
}

/// Whether `byte` may appear in a token: the base64url alphabet, or the `.`
/// between two parts.
fn is_token_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.')
}

impl fmt::Debug for UnverifiedJwt {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "UnverifiedJwt(<redacted>)")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_a_three_part_token_and_exposes_it_only_on_request() {
        let token = UnverifiedJwt::parse("eyJhbGci.eyJ1c2Vy.c2lnbmF0dXJl-_").unwrap();
        assert_eq!(token.expose_secret(), "eyJhbGci.eyJ1c2Vy.c2lnbmF0dXJl-_");
    }

    #[test]
    fn debug_output_does_not_contain_the_token() {
        let token = UnverifiedJwt::parse("eyJhbGci.eyJ1c2Vy.c2lnbmF0dXJl").unwrap();
        assert_eq!(format!("{token:?}"), "UnverifiedJwt(<redacted>)");
    }

    #[test]
    fn rejects_empty_input() {
        assert_eq!(UnverifiedJwt::parse("").unwrap_err(), JwtError::Empty);
    }

    #[test]
    fn accepts_8192_bytes_and_rejects_8193() {
        let at_limit = format!("a.{}.c", "b".repeat(8188));
        let over_limit = format!("a.{}.c", "b".repeat(8189));

        assert!(UnverifiedJwt::parse(&at_limit).is_ok());
        assert_eq!(
            UnverifiedJwt::parse(&over_limit).unwrap_err(),
            JwtError::TooLong
        );
    }

    #[test]
    fn rejects_text_that_is_not_three_non_empty_parts() {
        for input in ["abc", "a.b", "a.b.c.d", "a.b.", "a..c", ".b.c", ".."] {
            assert_eq!(
                UnverifiedJwt::parse(input).unwrap_err(),
                JwtError::NotThreeParts,
                "{input}"
            );
        }
    }

    #[test]
    fn rejects_characters_outside_the_base64url_alphabet() {
        for input in [
            "Bearer a.b.c",
            "a.b.c ",
            "a.b.c\n",
            "a.b.c=",
            "a.b+.c",
            "a.b/.c",
            "a.b.c\u{e9}",
        ] {
            assert_eq!(
                UnverifiedJwt::parse(input).unwrap_err(),
                JwtError::InvalidCharacter,
                "{input:?}"
            );
        }
    }
}
