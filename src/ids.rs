//! Identifier types for security-relevant values.
//!
//! Each kind of identifier is its own type, so the compiler rejects a payment
//! ID where a merchant ID is expected. This compiles:
//!
//! ```
//! use secure_api::ids::MerchantId;
//!
//! fn needs_merchant(_id: &MerchantId) {}
//!
//! let merchant = MerchantId::parse("merchant_a").unwrap();
//! needs_merchant(&merchant);
//! ```
//!
//! The same code with a payment ID does not:
//!
//! ```compile_fail
//! use secure_api::ids::{MerchantId, PaymentId};
//!
//! fn needs_merchant(_id: &MerchantId) {}
//!
//! let payment = PaymentId::parse("pay_7").unwrap();
//! needs_merchant(&payment);
//! ```

use std::fmt;

/// Longest identifier accepted, in bytes.
const MAX_ID_LEN: usize = 64;

/// Why a string was rejected as an identifier.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IdError {
    /// The input was empty.
    Empty,
    /// The input was longer than 64 bytes.
    TooLong,
    /// The input contained a character other than an ASCII letter, an ASCII
    /// digit, `_`, or `-`.
    InvalidCharacter(char),
}

impl fmt::Display for IdError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Empty => write!(f, "identifier is empty"),
            Self::TooLong => write!(f, "identifier is longer than {MAX_ID_LEN} bytes"),
            Self::InvalidCharacter(c) => write!(f, "identifier contains invalid character {c:?}"),
        }
    }
}

impl std::error::Error for IdError {}

fn is_valid_id_character(c: char) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, '_' | '-')
}

fn validate(input: &str) -> Result<(), IdError> {
    if input.is_empty() {
        return Err(IdError::Empty);
    }
    if input.len() > MAX_ID_LEN {
        return Err(IdError::TooLong);
    }
    if let Some(c) = input.chars().find(|&c| !is_valid_id_character(c)) {
        return Err(IdError::InvalidCharacter(c));
    }
    Ok(())
}

/// Defines an identifier type: a `String` that can only be created through
/// validation. Every identifier type is defined with this macro, so none can
/// skip the validation.
macro_rules! id_type {
    ($name:ident, $doc:literal) => {
        #[doc = $doc]
        #[derive(Debug, Clone, PartialEq, Eq)]
        pub struct $name(String);

        impl $name {
            /// Validates `input` and wraps it as this identifier type.
            pub fn parse(input: &str) -> Result<Self, IdError> {
                validate(input)?;
                Ok(Self(input.to_owned()))
            }

            /// Returns the identifier as text.
            pub fn as_str(&self) -> &str {
                &self.0
            }
        }
    };
}

id_type!(MerchantId, "Identifies a merchant account.");
id_type!(PaymentId, "Identifies a payment.");
id_type!(
    ProfileId,
    "Identifies a business profile inside a merchant account."
);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_letters_digits_underscore_and_hyphen() {
        let payment = PaymentId::parse("pay_7").unwrap();
        assert_eq!(payment.as_str(), "pay_7");

        let merchant = MerchantId::parse("merchant-A_1").unwrap();
        assert_eq!(merchant.as_str(), "merchant-A_1");
    }

    #[test]
    fn rejects_empty_input() {
        assert_eq!(PaymentId::parse(""), Err(IdError::Empty));
        assert_eq!(MerchantId::parse(""), Err(IdError::Empty));
    }

    #[test]
    fn accepts_64_bytes_and_rejects_65() {
        let at_limit = "a".repeat(64);
        let over_limit = "a".repeat(65);

        assert!(PaymentId::parse(&at_limit).is_ok());
        assert_eq!(PaymentId::parse(&over_limit), Err(IdError::TooLong));
    }

    #[test]
    fn rejects_characters_outside_the_allowed_set() {
        assert_eq!(
            PaymentId::parse("pay/7"),
            Err(IdError::InvalidCharacter('/'))
        );
        assert_eq!(
            PaymentId::parse("pay 7"),
            Err(IdError::InvalidCharacter(' '))
        );
        assert_eq!(
            MerchantId::parse("caf\u{e9}"),
            Err(IdError::InvalidCharacter('\u{e9}'))
        );
    }

    #[test]
    fn rejects_surrounding_whitespace_instead_of_trimming() {
        assert_eq!(
            PaymentId::parse(" pay_7"),
            Err(IdError::InvalidCharacter(' '))
        );
        assert_eq!(
            PaymentId::parse("pay_7\n"),
            Err(IdError::InvalidCharacter('\n'))
        );
    }
}
