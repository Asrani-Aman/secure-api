//! Running a route's policy for a request that presents an API key.

use std::fmt;

use super::{
    verify_api_key, ApiKeyAuthProfile, ApiKeyError, ApiKeyStore, ApiKeyVerificationError,
    UnverifiedApiKey,
};
use crate::action::{authorize_action, AuthorizedCaller, CallerPermissions};
use crate::route::AuthorizedRoute;

/// Why a request was stopped before its handler.
///
/// `E` is the storage's error type. Suggested HTTP answers: `401` for
/// [`Self::MissingKey`], [`Self::MalformedKey`] and a key that is unknown or
/// expired; `403` for [`Self::ActionDenied`]; `500` for a failed storage
/// lookup.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ApiKeyRequestError<E> {
    /// The request carried no API key.
    MissingKey,
    /// The request's API key does not have an acceptable shape.
    MalformedKey(ApiKeyError),
    /// The key was not verified.
    Verification(ApiKeyVerificationError<E>),
    /// The key is valid, but its identity may not perform the route's action.
    ActionDenied,
}

impl<E: fmt::Display> fmt::Display for ApiKeyRequestError<E> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MissingKey => write!(f, "the request has no API key"),
            Self::MalformedKey(error) => write!(f, "{error}"),
            Self::Verification(error) => write!(f, "{error}"),
            Self::ActionDenied => write!(f, "the caller is not allowed to perform this action"),
        }
    }
}

impl<E: fmt::Debug + fmt::Display> std::error::Error for ApiKeyRequestError<E> {}

/// Runs `route`'s policy for a request that presents an API key.
///
/// `route` names its profile in its type, and `profile` must be a value of
/// that same type. The profile supplies the fingerprinter and the storage
/// for that kind of caller. `presented_key` is the raw text the request
/// sent, or `None` if it sent no key. The key is shape-checked and verified,
/// and the resulting caller is checked against the action the route
/// declares. The returned [`AuthorizedCaller`] is what a handler for this
/// route should require as an argument.
///
/// # Example
///
/// ```
/// use secure_api::action::{AuthorizedCaller, CallerPermissions};
/// use secure_api::api_key::{
///     authorize_api_key_request, ApiKeyAuthProfile, ApiKeyFingerprint, ApiKeyFingerprinter,
///     ApiKeyRecord, ApiKeyRequestError, ApiKeyStore, UnverifiedApiKey,
/// };
/// use secure_api::route::{AuthorizedRoute, Method};
///
/// #[derive(Clone)]
/// enum Action {
///     ReadPayment,
/// }
///
/// struct Merchant;
///
/// impl CallerPermissions for Merchant {
///     type Action = Action;
///
///     fn permits(&self, _action: &Action) -> bool {
///         true
///     }
/// }
///
/// // A real service computes a keyed hash here.
/// struct KeyHasher;
///
/// impl ApiKeyFingerprinter for KeyHasher {
///     fn fingerprint(&self, _key: &UnverifiedApiKey) -> ApiKeyFingerprint {
///         unimplemented!("left out of this example")
///     }
/// }
///
/// // A real service looks the fingerprint up in its database here.
/// struct KeyTable;
///
/// impl ApiKeyStore for KeyTable {
///     type Identity = Merchant;
///     type Error = String;
///
///     async fn find(
///         &self,
///         _fingerprint: &ApiKeyFingerprint,
///     ) -> Result<Option<ApiKeyRecord<Merchant>>, String> {
///         unimplemented!("left out of this example")
///     }
/// }
///
/// // Two kinds of caller. They share the hasher type, the table type and the
/// // identity type, so only the profile type tells them apart.
/// struct SecretKeys {
///     hasher: KeyHasher,
///     table: KeyTable,
/// }
///
/// impl ApiKeyAuthProfile for SecretKeys {
///     type Identity = Merchant;
///     type Fingerprinter = KeyHasher;
///     type Store = KeyTable;
///
///     const NAME: &'static str = "secret key";
///     const HEADER: &'static str = "api-key";
///
///     fn fingerprinter(&self) -> &KeyHasher {
///         &self.hasher
///     }
///
///     fn store(&self) -> &KeyTable {
///         &self.table
///     }
/// }
///
/// struct PublishableKeys {
///     hasher: KeyHasher,
///     table: KeyTable,
/// }
///
/// impl ApiKeyAuthProfile for PublishableKeys {
///     type Identity = Merchant;
///     type Fingerprinter = KeyHasher;
///     type Store = KeyTable;
///
///     const NAME: &'static str = "publishable key";
///     const HEADER: &'static str = "api-key";
///
///     fn fingerprinter(&self) -> &KeyHasher {
///         &self.hasher
///     }
///
///     fn store(&self) -> &KeyTable {
///         &self.table
///     }
/// }
///
/// // The route's type says which profile it accepts: `SecretKeys`.
/// fn read_payment_route() -> AuthorizedRoute<SecretKeys, Action> {
///     AuthorizedRoute::new(
///         Method::Get,
///         "/payments/{payment_id}",
///         Action::ReadPayment,
///         "payment",
///     )
/// }
///
/// async fn check_request(
///     keys: &SecretKeys,
///     presented_key: Option<&str>,
/// ) -> Result<AuthorizedCaller<Merchant, Action>, ApiKeyRequestError<String>> {
///     authorize_api_key_request(&read_payment_route(), keys, presented_key).await
/// }
/// ```
///
/// # What does not compile
///
/// Both examples below start with the same types as the example above.
///
/// A route declared for one profile cannot be checked with another profile,
/// even when the two share their storage type and their identity type:
///
/// ```compile_fail
/// # use secure_api::action::{AuthorizedCaller, CallerPermissions};
/// # use secure_api::api_key::{
/// #     authorize_api_key_request, ApiKeyAuthProfile, ApiKeyFingerprint, ApiKeyFingerprinter,
/// #     ApiKeyRecord, ApiKeyRequestError, ApiKeyStore, UnverifiedApiKey,
/// # };
/// # use secure_api::route::{AuthorizedRoute, Method};
/// # #[derive(Clone)]
/// # enum Action {
/// #     ReadPayment,
/// # }
/// # struct Merchant;
/// # impl CallerPermissions for Merchant {
/// #     type Action = Action;
/// #     fn permits(&self, _action: &Action) -> bool {
/// #         true
/// #     }
/// # }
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
/// # struct PublishableKeys {
/// #     hasher: KeyHasher,
/// #     table: KeyTable,
/// # }
/// # impl ApiKeyAuthProfile for PublishableKeys {
/// #     type Identity = Merchant;
/// #     type Fingerprinter = KeyHasher;
/// #     type Store = KeyTable;
/// #     const NAME: &'static str = "publishable key";
/// #     const HEADER: &'static str = "api-key";
/// #     fn fingerprinter(&self) -> &KeyHasher {
/// #         &self.hasher
/// #     }
/// #     fn store(&self) -> &KeyTable {
/// #         &self.table
/// #     }
/// # }
/// # fn read_payment_route() -> AuthorizedRoute<SecretKeys, Action> {
/// #     AuthorizedRoute::new(
/// #         Method::Get,
/// #         "/payments/{payment_id}",
/// #         Action::ReadPayment,
/// #         "payment",
/// #     )
/// # }
/// async fn check_request(
///     keys: &PublishableKeys,
///     presented_key: Option<&str>,
/// ) -> Result<AuthorizedCaller<Merchant, Action>, ApiKeyRequestError<String>> {
///     authorize_api_key_request(&read_payment_route(), keys, presented_key).await
/// }
/// ```
///
/// A [`PublicRoute`](crate::route::PublicRoute) is a different type from an
/// [`AuthorizedRoute`], so it cannot be sent through this check:
///
/// ```compile_fail
/// # use secure_api::action::{AuthorizedCaller, CallerPermissions};
/// # use secure_api::api_key::{
/// #     authorize_api_key_request, ApiKeyAuthProfile, ApiKeyFingerprint, ApiKeyFingerprinter,
/// #     ApiKeyRecord, ApiKeyRequestError, ApiKeyStore, UnverifiedApiKey,
/// # };
/// # use secure_api::route::{AuthorizedRoute, Method};
/// # #[derive(Clone)]
/// # enum Action {
/// #     ReadPayment,
/// # }
/// # struct Merchant;
/// # impl CallerPermissions for Merchant {
/// #     type Action = Action;
/// #     fn permits(&self, _action: &Action) -> bool {
/// #         true
/// #     }
/// # }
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
/// # struct PublishableKeys {
/// #     hasher: KeyHasher,
/// #     table: KeyTable,
/// # }
/// # impl ApiKeyAuthProfile for PublishableKeys {
/// #     type Identity = Merchant;
/// #     type Fingerprinter = KeyHasher;
/// #     type Store = KeyTable;
/// #     const NAME: &'static str = "publishable key";
/// #     const HEADER: &'static str = "api-key";
/// #     fn fingerprinter(&self) -> &KeyHasher {
/// #         &self.hasher
/// #     }
/// #     fn store(&self) -> &KeyTable {
/// #         &self.table
/// #     }
/// # }
/// # fn read_payment_route() -> AuthorizedRoute<SecretKeys, Action> {
/// #     AuthorizedRoute::new(
/// #         Method::Get,
/// #         "/payments/{payment_id}",
/// #         Action::ReadPayment,
/// #         "payment",
/// #     )
/// # }
/// use secure_api::route::{PublicRoute, PublicRouteKind};
///
/// async fn check_request(
///     keys: &SecretKeys,
///     presented_key: Option<&str>,
/// ) -> Result<AuthorizedCaller<Merchant, Action>, ApiKeyRequestError<String>> {
///     let health = PublicRoute::new(Method::Get, "/health", PublicRouteKind::HealthCheck);
///
///     authorize_api_key_request(&health, keys, presented_key).await
/// }
/// ```
pub async fn authorize_api_key_request<P, A>(
    route: &AuthorizedRoute<P, A>,
    profile: &P,
    presented_key: Option<&str>,
) -> Result<AuthorizedCaller<P::Identity, A>, ApiKeyRequestError<<P::Store as ApiKeyStore>::Error>>
where
    P: ApiKeyAuthProfile,
    P::Identity: CallerPermissions<Action = A>,
    A: Clone,
{
    let presented_key = presented_key.ok_or(ApiKeyRequestError::MissingKey)?;
    let key = UnverifiedApiKey::parse(presented_key).map_err(ApiKeyRequestError::MalformedKey)?;

    let caller = verify_api_key(&key, profile.fingerprinter(), profile.store())
        .await
        .map_err(ApiKeyRequestError::Verification)?;

    authorize_action(caller, route.action().clone()).map_err(|_| ApiKeyRequestError::ActionDenied)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::api_key::{ApiKeyFingerprint, ApiKeyFingerprinter, ApiKeyRecord, Expiry};
    use crate::route::Method;
    use crate::test_support::run_ready;

    #[derive(Debug, Clone, PartialEq)]
    enum Action {
        ReadPayment,
        RefundPayment,
    }

    /// A merchant whose key may read payments but not refund them.
    #[derive(Debug, PartialEq)]
    struct ReadOnlyMerchant {
        name: String,
    }

    impl CallerPermissions for ReadOnlyMerchant {
        type Action = Action;

        fn permits(&self, action: &Action) -> bool {
            *action == Action::ReadPayment
        }
    }

    /// Stand-in for a real algorithm: reverses the key's bytes.
    struct ReversingFingerprinter;

    impl ApiKeyFingerprinter for ReversingFingerprinter {
        fn fingerprint(&self, key: &UnverifiedApiKey) -> ApiKeyFingerprint {
            let reversed = key.expose_secret().bytes().rev().collect();
            ApiKeyFingerprint::from_bytes(reversed)
        }
    }

    /// Stand-in storage holding the key `dev_abc`, owned by `merchant_a`.
    struct OneKeyStore;

    impl ApiKeyStore for OneKeyStore {
        type Identity = ReadOnlyMerchant;
        type Error = String;

        async fn find(
            &self,
            fingerprint: &ApiKeyFingerprint,
        ) -> Result<Option<ApiKeyRecord<ReadOnlyMerchant>>, String> {
            if fingerprint.as_bytes() == b"cba_ved" {
                Ok(Some(ApiKeyRecord {
                    identity: ReadOnlyMerchant {
                        name: "merchant_a".to_owned(),
                    },
                    expiry: Expiry::Never,
                }))
            } else {
                Ok(None)
            }
        }
    }

    /// The profile for merchants: how their keys are hashed and stored.
    struct MerchantKeys {
        fingerprinter: ReversingFingerprinter,
        keys: OneKeyStore,
    }

    impl ApiKeyAuthProfile for MerchantKeys {
        type Identity = ReadOnlyMerchant;
        type Fingerprinter = ReversingFingerprinter;
        type Store = OneKeyStore;

        const NAME: &'static str = "merchant";
        const HEADER: &'static str = "api-key";

        fn fingerprinter(&self) -> &ReversingFingerprinter {
            &self.fingerprinter
        }

        fn store(&self) -> &OneKeyStore {
            &self.keys
        }
    }

    fn read_route() -> AuthorizedRoute<MerchantKeys, Action> {
        AuthorizedRoute::new(
            Method::Get,
            "/payments/{payment_id}",
            Action::ReadPayment,
            "payment",
        )
    }

    fn refund_route() -> AuthorizedRoute<MerchantKeys, Action> {
        AuthorizedRoute::new(
            Method::Post,
            "/payments/{payment_id}/refund",
            Action::RefundPayment,
            "payment",
        )
    }

    fn check(
        route: &AuthorizedRoute<MerchantKeys, Action>,
        presented_key: Option<&str>,
    ) -> Result<AuthorizedCaller<ReadOnlyMerchant, Action>, ApiKeyRequestError<String>> {
        let merchants = MerchantKeys {
            fingerprinter: ReversingFingerprinter,
            keys: OneKeyStore,
        };

        run_ready(authorize_api_key_request(route, &merchants, presented_key))
    }

    #[test]
    fn a_valid_key_is_authorized_for_the_action_the_route_declares() {
        let authorized = check(&read_route(), Some("dev_abc")).unwrap();

        assert_eq!(authorized.caller().identity().name, "merchant_a");
        assert_eq!(authorized.action(), &Action::ReadPayment);
    }

    #[test]
    fn a_request_without_a_key_is_stopped() {
        let error = check(&read_route(), None).unwrap_err();

        assert_eq!(error, ApiKeyRequestError::MissingKey);
    }

    #[test]
    fn a_key_with_a_bad_shape_is_stopped_before_any_lookup() {
        let error = check(&read_route(), Some("")).unwrap_err();

        assert_eq!(error, ApiKeyRequestError::MalformedKey(ApiKeyError::Empty));
    }

    #[test]
    fn an_unknown_key_is_stopped() {
        let error = check(&read_route(), Some("dev_abd")).unwrap_err();

        assert_eq!(
            error,
            ApiKeyRequestError::Verification(ApiKeyVerificationError::UnknownKey)
        );
    }

    #[test]
    fn a_valid_key_is_stopped_when_its_identity_may_not_perform_the_action() {
        let error = check(&refund_route(), Some("dev_abc")).unwrap_err();

        assert_eq!(error, ApiKeyRequestError::ActionDenied);
    }
}
