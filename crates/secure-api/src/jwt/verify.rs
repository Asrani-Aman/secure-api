//! Turning an unverified token into a verified caller.

use std::fmt;

use jsonwebtoken::errors::ErrorKind;
use jsonwebtoken::Validation;
use serde::de::DeserializeOwned;

use super::{JwtCallerStore, JwtVerificationKey, UnverifiedJwt};
use crate::caller::VerifiedCaller;
use crate::credential::CredentialStatus;

/// Why a token was not accepted.
///
/// `E` is the storage's error type. Tell the caller of the API no more than
/// "unauthorized" for every variant but [`Self::Store`]; the difference
/// between them is for the application's own logs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum JwtVerificationError<E> {
    /// The token names another algorithm, its signature is wrong, it has no
    /// expiry time, or its content cannot be read as the expected claims.
    InvalidToken,
    /// The signature is right and the expiry time has been reached.
    Expired,
    /// The token is good, but the storage knows no caller for its claims.
    UnknownCaller,
    /// The token is good, but the storage reports its caller as revoked.
    Revoked,
    /// The storage lookup failed, so the caller could not be checked.
    Store(E),
}

impl<E: fmt::Display> fmt::Display for JwtVerificationError<E> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidToken => write!(f, "token is not valid"),
            Self::Expired => write!(f, "token has expired"),
            Self::UnknownCaller => write!(f, "token's caller is not known"),
            Self::Revoked => write!(f, "token's caller has been revoked"),
            Self::Store(error) => write!(f, "caller lookup failed: {error}"),
        }
    }
}

impl<E: fmt::Debug + fmt::Display> std::error::Error for JwtVerificationError<E> {}

/// Verifies `token` and returns the caller it belongs to.
///
/// The token is checked against `key` first: algorithm, signature and
/// expiry. Only the claims of a token that passed are given to `store`,
/// which must find the caller and report an active status. This is the only
/// way to obtain a [`VerifiedCaller`] from a token.
pub async fn verify_jwt<S>(
    token: &UnverifiedJwt,
    key: &JwtVerificationKey,
    store: &S,
) -> Result<VerifiedCaller<S::Identity>, JwtVerificationError<S::Error>>
where
    S: JwtCallerStore,
{
    let claims = checked_claims::<S::Claims>(token, key).map_err(|error| match error {
        TokenCheckError::Invalid => JwtVerificationError::InvalidToken,
        TokenCheckError::Expired => JwtVerificationError::Expired,
    })?;

    let record = store
        .find(claims)
        .await
        .map_err(JwtVerificationError::Store)?
        .ok_or(JwtVerificationError::UnknownCaller)?;

    match record.status {
        CredentialStatus::Active => Ok(VerifiedCaller::new(record.identity)),
        CredentialStatus::Revoked => Err(JwtVerificationError::Revoked),
    }
}

/// Why a token failed the check against a key.
#[derive(Debug, Clone, PartialEq, Eq)]
enum TokenCheckError {
    /// The token names another algorithm, its signature is wrong, it has no
    /// expiry time, or its content cannot be read as the expected claims.
    Invalid,
    /// The signature is right and the expiry time has been reached.
    Expired,
}

/// Checks `token` against `key` and returns the claims it carries.
///
/// The token must name the algorithm of `key`, carry a signature made with
/// that key, and carry an expiry time (`exp`). It is refused from that time
/// plus the key's expiry leeway onwards.
///
/// The claims say who the token was issued to. They do not say whether that
/// caller is still allowed in.
fn checked_claims<C: DeserializeOwned>(
    token: &UnverifiedJwt,
    key: &JwtVerificationKey,
) -> Result<C, TokenCheckError> {
    let mut rules = Validation::new(key.algorithm());
    // The key's own leeway, which is 0 unless the application asked for
    // more. The library's default is 60 seconds.
    rules.leeway = key.expiry_leeway_secs();
    // Expired at or after the expiry time plus the leeway (RFC 7519,
    // section 4.1.4), the rule API keys follow too. With the library's
    // default of 0, a token is still accepted one second longer.
    rules.reject_tokens_expiring_in_less_than = 1;

    match jsonwebtoken::decode::<C>(token.expose_secret(), key.decoding_key(), &rules) {
        Ok(data) => Ok(data.claims),
        Err(error) => match error.kind() {
            ErrorKind::ExpiredSignature => Err(TokenCheckError::Expired),
            _ => Err(TokenCheckError::Invalid),
        },
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::time::Duration;

    use jsonwebtoken::{get_current_timestamp, Algorithm, EncodingKey, Header};

    use super::*;
    use crate::jwt::JwtCallerRecord;
    use crate::test_support::run_ready;

    const SECRET: &[u8] = b"0123456789abcdef0123456789abcdef";
    const OTHER_SECRET: &[u8] = b"fedcba9876543210fedcba9876543210";

    /// Claims for these tests: every value is a number, so no claims struct
    /// is needed yet.
    type Claims = BTreeMap<String, u64>;

    fn claims(entries: &[(&str, u64)]) -> Claims {
        entries
            .iter()
            .map(|(name, value)| (name.to_string(), *value))
            .collect()
    }

    fn sign(algorithm: Algorithm, secret: &[u8], claims: &Claims) -> UnverifiedJwt {
        let key = EncodingKey::from_secret(secret).unwrap();
        let text = jsonwebtoken::encode(&Header::new(algorithm), claims, &key).unwrap();
        UnverifiedJwt::parse(&text).unwrap()
    }

    fn check(token: &UnverifiedJwt) -> Result<Claims, TokenCheckError> {
        checked_claims(token, &JwtVerificationKey::hs256(SECRET).unwrap())
    }

    fn in_one_hour() -> u64 {
        get_current_timestamp() + 3600
    }

    #[test]
    fn returns_the_claims_of_a_token_signed_with_the_key() {
        let issued = claims(&[("exp", in_one_hour()), ("user", 7)]);
        let token = sign(Algorithm::HS256, SECRET, &issued);

        assert_eq!(check(&token), Ok(issued));
    }

    #[test]
    fn rejects_a_token_signed_with_another_secret() {
        let token = sign(
            Algorithm::HS256,
            OTHER_SECRET,
            &claims(&[("exp", in_one_hour())]),
        );

        assert_eq!(check(&token), Err(TokenCheckError::Invalid));
    }

    #[test]
    fn rejects_a_token_that_names_another_algorithm_or_none() {
        let hs384 = sign(Algorithm::HS384, SECRET, &claims(&[("exp", in_one_hour())]));
        // Header `{"alg":"none","typ":"JWT"}`, payload
        // `{"exp":9999999999,"user":7}`, and a signature that is not one.
        let none = UnverifiedJwt::parse(
            "eyJhbGciOiJub25lIiwidHlwIjoiSldUIn0.eyJleHAiOjk5OTk5OTk5OTksInVzZXIiOjd9.c2ln",
        )
        .unwrap();

        assert_eq!(check(&hs384), Err(TokenCheckError::Invalid));
        assert_eq!(check(&none), Err(TokenCheckError::Invalid));
    }

    #[test]
    fn rejects_a_token_from_the_second_its_expiry_time_names() {
        let token = sign(
            Algorithm::HS256,
            SECRET,
            &claims(&[("exp", get_current_timestamp())]),
        );

        assert_eq!(check(&token), Err(TokenCheckError::Expired));
    }

    #[test]
    fn a_key_with_leeway_accepts_a_token_until_its_expiry_time_plus_the_leeway() {
        let expired_for = |seconds| {
            let exp = get_current_timestamp() - seconds;
            sign(Algorithm::HS256, SECRET, &claims(&[("exp", exp)]))
        };
        let lenient = JwtVerificationKey::hs256(SECRET)
            .unwrap()
            .with_expiry_leeway(Duration::from_secs(60))
            .unwrap();

        assert_eq!(check(&expired_for(30)), Err(TokenCheckError::Expired));
        assert!(checked_claims::<Claims>(&expired_for(30), &lenient).is_ok());
        assert_eq!(
            checked_claims::<Claims>(&expired_for(60), &lenient),
            Err(TokenCheckError::Expired)
        );
    }

    #[test]
    fn rejects_a_token_with_no_expiry_time() {
        let token = sign(Algorithm::HS256, SECRET, &claims(&[("user", 7)]));

        assert_eq!(check(&token), Err(TokenCheckError::Invalid));
    }

    /// Stand-in storage: user 7 is active, user 8 is revoked, and there is
    /// no other user.
    struct TwoUserStore;

    impl JwtCallerStore for TwoUserStore {
        type Claims = Claims;
        type Identity = String;
        type Error = String;

        async fn find(&self, claims: Claims) -> Result<Option<JwtCallerRecord<String>>, String> {
            let status = match claims.get("user").copied() {
                Some(7) => CredentialStatus::Active,
                Some(8) => CredentialStatus::Revoked,
                _ => return Ok(None),
            };
            Ok(Some(JwtCallerRecord {
                identity: format!("user_{}", claims["user"]),
                status,
            }))
        }
    }

    /// Stand-in storage whose every lookup fails.
    struct BrokenStore;

    impl JwtCallerStore for BrokenStore {
        type Claims = Claims;
        type Identity = String;
        type Error = String;

        async fn find(&self, _claims: Claims) -> Result<Option<JwtCallerRecord<String>>, String> {
            Err("database unreachable".to_owned())
        }
    }

    /// A token for `user` that passes the check against `SECRET`.
    fn token_for(user: u64) -> UnverifiedJwt {
        sign(
            Algorithm::HS256,
            SECRET,
            &claims(&[("exp", in_one_hour()), ("user", user)]),
        )
    }

    fn verify<S: JwtCallerStore>(
        token: &UnverifiedJwt,
        store: &S,
    ) -> Result<VerifiedCaller<S::Identity>, JwtVerificationError<S::Error>> {
        let key = JwtVerificationKey::hs256(SECRET).unwrap();
        run_ready(verify_jwt(token, &key, store))
    }

    #[test]
    fn a_good_token_of_an_active_caller_gives_that_caller() {
        let caller = verify(&token_for(7), &TwoUserStore).unwrap();

        assert_eq!(caller.identity(), "user_7");
    }

    #[test]
    fn a_good_token_of_an_unknown_caller_is_rejected() {
        let error = verify(&token_for(9), &TwoUserStore).unwrap_err();

        assert_eq!(error, JwtVerificationError::UnknownCaller);
    }

    #[test]
    fn a_good_token_of_a_revoked_caller_is_rejected() {
        let error = verify(&token_for(8), &TwoUserStore).unwrap_err();

        assert_eq!(error, JwtVerificationError::Revoked);
    }

    #[test]
    fn a_failed_lookup_is_reported_as_a_storage_error() {
        let error = verify(&token_for(7), &BrokenStore).unwrap_err();

        assert_eq!(
            error,
            JwtVerificationError::Store("database unreachable".to_owned())
        );
    }

    #[test]
    fn a_token_that_fails_the_key_check_never_reaches_the_storage() {
        let forged = sign(
            Algorithm::HS256,
            OTHER_SECRET,
            &claims(&[("exp", in_one_hour()), ("user", 7)]),
        );
        let expired = sign(
            Algorithm::HS256,
            SECRET,
            &claims(&[("exp", get_current_timestamp()), ("user", 7)]),
        );

        // `BrokenStore` fails every lookup, so a lookup would show as `Store`.
        assert_eq!(
            verify(&forged, &BrokenStore).unwrap_err(),
            JwtVerificationError::InvalidToken
        );
        assert_eq!(
            verify(&expired, &BrokenStore).unwrap_err(),
            JwtVerificationError::Expired
        );
    }
}
