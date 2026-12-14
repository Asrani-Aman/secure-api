//! Stand-ins for the unit tests of the `jwt` feature.

use std::collections::BTreeMap;

use jsonwebtoken::{get_current_timestamp, Algorithm, EncodingKey, Header};
use secure_api::credential::CredentialStatus;
use secure_api::jwt::{JwtAuthProfile, JwtCallerRecord, JwtCallerStore, JwtVerificationKey};

use super::Merchant;

/// The secret that `MerchantTokens` checks signatures with.
pub(crate) const SECRET: &[u8] = b"0123456789abcdef0123456789abcdef";

/// Claims for these tests: every value is a number, so no claims struct is
/// needed.
type Claims = BTreeMap<String, u64>;

/// The text of a token that names merchant number `merchant`, expires at
/// `expires_at` (seconds since 1970) and is signed with `secret`.
pub(crate) fn signed_token(secret: &[u8], merchant: u64, expires_at: u64) -> String {
    let claims = Claims::from([
        ("exp".to_string(), expires_at),
        ("merchant".to_string(), merchant),
    ]);
    let key = EncodingKey::from_secret(secret).unwrap();
    jsonwebtoken::encode(&Header::new(Algorithm::HS256), &claims, &key).unwrap()
}

pub(crate) fn in_one_hour() -> u64 {
    get_current_timestamp() + 3600
}

/// A token for `merchant` that passes the signature and expiry checks of
/// `MerchantTokens`.
pub(crate) fn token_for(merchant: u64) -> String {
    signed_token(SECRET, merchant, in_one_hour())
}

/// Stand-in storage: merchant 1 is `merchant_a` and active, merchant 2 is
/// `merchant_b` and revoked, and there is no other merchant.
pub(crate) struct TwoMerchantStore;

impl JwtCallerStore for TwoMerchantStore {
    type Claims = Claims;
    type Identity = Merchant;
    type Error = String;

    async fn find(&self, claims: Claims) -> Result<Option<JwtCallerRecord<Merchant>>, String> {
        let (id, status) = match claims.get("merchant") {
            Some(1) => ("merchant_a", CredentialStatus::Active),
            Some(2) => ("merchant_b", CredentialStatus::Revoked),
            _ => return Ok(None),
        };
        Ok(Some(JwtCallerRecord {
            identity: Merchant { id },
            status,
        }))
    }
}

/// The profile an application would write for merchants who present a
/// token. Its callers have the same identity type as those of
/// `MerchantKeys`.
pub(crate) struct MerchantTokens {
    key: JwtVerificationKey,
    merchants: TwoMerchantStore,
}

impl MerchantTokens {
    pub(crate) fn new() -> Self {
        Self {
            key: JwtVerificationKey::hs256(SECRET).unwrap(),
            merchants: TwoMerchantStore,
        }
    }
}

impl JwtAuthProfile for MerchantTokens {
    type Identity = Merchant;
    type Store = TwoMerchantStore;

    const NAME: &'static str = "merchant token";

    fn verification_key(&self) -> &JwtVerificationKey {
        &self.key
    }

    fn store(&self) -> &TwoMerchantStore {
        &self.merchants
    }
}
