//! Running a route's policy for a request that presents an API key.

use std::fmt;

use super::{
    verify_api_key, ApiKeyAuthProfile, ApiKeyError, ApiKeyStore, ApiKeyVerificationError,
    UnverifiedApiKey,
};
use crate::action::{authorize_action, AuthorizedCaller, CallerPermissions};
use crate::route::{Credential, Route, RoutePolicy};

/// Why a request was stopped before its handler.
///
/// `E` is the storage's error type. Suggested HTTP answers: `401` for
/// [`Self::MissingKey`], [`Self::MalformedKey`] and a key that is unknown or
/// expired; `403` for [`Self::ActionDenied`]; `500` for
/// [`Self::ApiKeyNotAccepted`] and a failed storage lookup.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ApiKeyRequestError<E> {
    /// The route's policy does not accept API keys. Either the route is
    /// public or it accepts other credentials only, so sending the request
    /// through this check is a mistake in the application's wiring.
    ApiKeyNotAccepted,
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
            Self::ApiKeyNotAccepted => write!(f, "this route does not accept API keys"),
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
/// `profile` says which kind of caller the route expects, and supplies the
/// fingerprinter and the storage for that kind. `presented_key` is the raw
/// text the request sent, or `None` if it sent no key. The key is
/// shape-checked and verified, and the resulting caller is checked against
/// the action the route declares. The returned [`AuthorizedCaller`] is what
/// a handler for this route should require as an argument.
pub async fn authorize_api_key_request<P, A>(
    route: &Route<A>,
    profile: &P,
    presented_key: Option<&str>,
) -> Result<AuthorizedCaller<P::Identity, A>, ApiKeyRequestError<<P::Store as ApiKeyStore>::Error>>
where
    P: ApiKeyAuthProfile,
    P::Identity: CallerPermissions<Action = A>,
    A: Clone,
{
    let RoutePolicy::Protected {
        credentials,
        action,
        ..
    } = route.policy()
    else {
        return Err(ApiKeyRequestError::ApiKeyNotAccepted);
    };
    if !credentials.contains(&Credential::ApiKey) {
        return Err(ApiKeyRequestError::ApiKeyNotAccepted);
    }

    let presented_key = presented_key.ok_or(ApiKeyRequestError::MissingKey)?;
    let key = UnverifiedApiKey::parse(presented_key).map_err(ApiKeyRequestError::MalformedKey)?;

    let caller = verify_api_key(&key, profile.fingerprinter(), profile.store())
        .await
        .map_err(ApiKeyRequestError::Verification)?;

    authorize_action(caller, action.clone()).map_err(|_| ApiKeyRequestError::ActionDenied)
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

    fn read_route() -> Route<Action> {
        Route::protected(
            Method::Get,
            "/payments/{payment_id}",
            Credential::ApiKey,
            Action::ReadPayment,
            "payment",
        )
    }

    fn refund_route() -> Route<Action> {
        Route::protected(
            Method::Post,
            "/payments/{payment_id}/refund",
            Credential::ApiKey,
            Action::RefundPayment,
            "payment",
        )
    }

    fn check(
        route: &Route<Action>,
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

    #[test]
    fn a_public_route_does_not_go_through_the_api_key_check() {
        let health = Route::public(Method::Get, "/health", "liveness probe");

        let error = check(&health, Some("dev_abc")).unwrap_err();

        assert_eq!(error, ApiKeyRequestError::ApiKeyNotAccepted);
    }
}
