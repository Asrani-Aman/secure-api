//! Authenticating a request that presents an API key, with no permission
//! check.

use std::fmt;

use super::{
    verify_api_key, ApiKeyAuthProfile, ApiKeyError, ApiKeyStore, ApiKeyVerificationError,
    UnverifiedApiKey,
};
use crate::caller::VerifiedCaller;
use crate::route::AuthenticatedRoute;

/// Why a request was not authenticated.
///
/// `E` is the storage's error type. Suggested HTTP answers: `401` for
/// [`Self::MissingKey`], [`Self::MalformedKey`] and a key that is unknown,
/// revoked or expired; `500` for a failed storage lookup.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ApiKeyAuthenticationError<E> {
    /// The request carried no API key.
    MissingKey,
    /// The request's API key does not have an acceptable shape.
    MalformedKey(ApiKeyError),
    /// The key was not verified.
    Verification(ApiKeyVerificationError<E>),
}

impl<E: fmt::Display> fmt::Display for ApiKeyAuthenticationError<E> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MissingKey => write!(f, "the request has no API key"),
            Self::MalformedKey(error) => write!(f, "{error}"),
            Self::Verification(error) => write!(f, "{error}"),
        }
    }
}

impl<E: fmt::Debug + fmt::Display> std::error::Error for ApiKeyAuthenticationError<E> {}

/// Authenticates a request to an [`AuthenticatedRoute`] that presents an API
/// key.
///
/// The route names its profile in its type, and `profile` must be a value of
/// that same type. Only the route's type is used; the route declares nothing
/// else to check. `presented_key` is the raw text the request sent, or
/// `None` if it sent no key. The key is shape-checked and verified.
///
/// The returned [`VerifiedCaller`] says who is calling. No action has been
/// checked for it, so it is not accepted where an
/// [`AuthorizedCaller`](crate::action::AuthorizedCaller) is required.
///
/// # Example
///
/// The profile `SecretKeys` is written as in the example at
/// [`authorize_api_key_request`](super::authorize_api_key_request).
///
/// ```
/// # use secure_api::api_key::{
/// #     ApiKeyAuthProfile, ApiKeyFingerprint, ApiKeyFingerprinter, ApiKeyRecord, ApiKeyStore,
/// #     UnverifiedApiKey,
/// # };
/// # struct Merchant;
/// # struct KeyHasher;
/// # impl ApiKeyFingerprinter for KeyHasher {
/// #     fn fingerprint(&self, _key: &UnverifiedApiKey) -> ApiKeyFingerprint {
/// #         unimplemented!("left out of this example")
/// #     }
/// # }
/// # struct KeyTable;
/// # impl ApiKeyStore for KeyTable {
/// #     type Identity = Merchant;
/// #     type Error = String;
/// #     async fn find(
/// #         &self,
/// #         _fingerprint: &ApiKeyFingerprint,
/// #     ) -> Result<Option<ApiKeyRecord<Merchant>>, String> {
/// #         unimplemented!("left out of this example")
/// #     }
/// # }
/// # struct SecretKeys {
/// #     hasher: KeyHasher,
/// #     table: KeyTable,
/// # }
/// # impl ApiKeyAuthProfile for SecretKeys {
/// #     type Identity = Merchant;
/// #     type Fingerprinter = KeyHasher;
/// #     type Store = KeyTable;
/// #     const NAME: &'static str = "secret key";
/// #     const HEADER: &'static str = "api-key";
/// #     fn fingerprinter(&self) -> &KeyHasher {
/// #         &self.hasher
/// #     }
/// #     fn store(&self) -> &KeyTable {
/// #         &self.table
/// #     }
/// # }
/// use secure_api::api_key::{authenticate_api_key_request, ApiKeyAuthenticationError};
/// use secure_api::caller::VerifiedCaller;
/// use secure_api::route::{AuthenticatedRoute, Method};
///
/// // Any merchant with a valid secret key may read its own account.
/// fn own_account_route() -> AuthenticatedRoute<SecretKeys> {
///     AuthenticatedRoute::new(Method::Get, "/account")
/// }
///
/// async fn check_request(
///     keys: &SecretKeys,
///     presented_key: Option<&str>,
/// ) -> Result<VerifiedCaller<Merchant>, ApiKeyAuthenticationError<String>> {
///     authenticate_api_key_request(&own_account_route(), keys, presented_key).await
/// }
/// ```
///
/// # What does not compile
///
/// - Passing an [`AuthorizedRoute`](crate::route::AuthorizedRoute). It
///   declares an action, and this function checks none, so the route cannot
///   be sent here to skip its action check.
/// - Checking a route with a profile other than the one the route's type
///   names, even when the two profiles share their storage type and their
///   identity type.
///
/// Each rule has a test in `src/api_key/compile_fail_tests.rs`.
pub async fn authenticate_api_key_request<P>(
    _route: &AuthenticatedRoute<P>,
    profile: &P,
    presented_key: Option<&str>,
) -> Result<VerifiedCaller<P::Identity>, ApiKeyAuthenticationError<<P::Store as ApiKeyStore>::Error>>
where
    P: ApiKeyAuthProfile,
{
    authenticate_presented_key(profile, presented_key).await
}

/// Shape-checks and verifies the key a request presented.
///
/// This is the authentication step that both API-key route checks start
/// with: [`authenticate_api_key_request`] and
/// [`authorize_api_key_request`](super::authorize_api_key_request). It is a
/// building block for those two, so it is visible only inside `api_key`.
pub(super) async fn authenticate_presented_key<P>(
    profile: &P,
    presented_key: Option<&str>,
) -> Result<VerifiedCaller<P::Identity>, ApiKeyAuthenticationError<<P::Store as ApiKeyStore>::Error>>
where
    P: ApiKeyAuthProfile,
{
    let presented_key = presented_key.ok_or(ApiKeyAuthenticationError::MissingKey)?;
    let key =
        UnverifiedApiKey::parse(presented_key).map_err(ApiKeyAuthenticationError::MalformedKey)?;

    verify_api_key(&key, profile.fingerprinter(), profile.store())
        .await
        .map_err(ApiKeyAuthenticationError::Verification)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::route::Method;
    use crate::test_support::{run_ready, MerchantKeys};

    fn check(
        presented_key: Option<&str>,
    ) -> Result<VerifiedCaller<String>, ApiKeyAuthenticationError<String>> {
        let route: AuthenticatedRoute<MerchantKeys> =
            AuthenticatedRoute::new(Method::Get, "/account");
        let merchants = MerchantKeys::new();

        run_ready(authenticate_api_key_request(
            &route,
            &merchants,
            presented_key,
        ))
    }

    #[test]
    fn a_valid_key_gives_a_verified_caller() {
        let caller = check(Some("dev_abc")).unwrap();

        assert_eq!(caller.identity(), "merchant_a");
    }

    #[test]
    fn a_request_without_a_key_is_stopped() {
        let error = check(None).unwrap_err();

        assert_eq!(error, ApiKeyAuthenticationError::MissingKey);
    }

    #[test]
    fn a_key_with_a_bad_shape_is_stopped() {
        let error = check(Some("")).unwrap_err();

        assert_eq!(
            error,
            ApiKeyAuthenticationError::MalformedKey(ApiKeyError::Empty)
        );
    }

    #[test]
    fn an_unknown_key_is_stopped() {
        let error = check(Some("dev_abd")).unwrap_err();

        assert_eq!(
            error,
            ApiKeyAuthenticationError::Verification(ApiKeyVerificationError::UnknownKey)
        );
    }
}
