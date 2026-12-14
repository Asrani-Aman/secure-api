//! Reading the API key a request presents, and checking it.

use actix_web::http::StatusCode;
use actix_web::{web, HttpRequest};
use secure_api::action::{AuthorizedCaller, CallerPermissions};
use secure_api::api_key::{
    authenticate_api_key_request, authorize_api_key_request, ApiKeyAuthProfile,
    ApiKeyAuthenticationError, ApiKeyAuthorizationError, ApiKeyVerificationError,
};
use secure_api::caller::VerifiedCaller;
use secure_api::route::{AuthenticatedRoute, AuthorizedRoute};

use crate::credential::{sealed, RequestCredential};
use crate::header_text::single_header_text;

/// An API key, sent in the header that the profile `P` names.
///
/// It holds the profile value that the key is checked with:
/// `ApiKeyHeader(web::Data::new(keys))`. A request that sends the header
/// twice, or with a value that is not text, is answered `401 Unauthorized`.
pub struct ApiKeyHeader<P>(pub web::Data<P>);

// Written by hand: `#[derive(Clone)]` would also require `P: Clone`, and a
// profile does not need to be `Clone`. `web::Data` is a shared pointer, so
// this copies the pointer and not the profile.
impl<P> Clone for ApiKeyHeader<P> {
    fn clone(&self) -> Self {
        Self(self.0.clone())
    }
}

impl<P> sealed::Sealed for ApiKeyHeader<P> {}

impl<P: ApiKeyAuthProfile + 'static> RequestCredential for ApiKeyHeader<P> {
    type Profile = P;
    type Identity = P::Identity;

    async fn authenticate(
        &self,
        route: &AuthenticatedRoute<P>,
        request: &HttpRequest,
    ) -> Result<VerifiedCaller<P::Identity>, StatusCode> {
        let presented =
            single_header_text(request, P::HEADER).map_err(|_| StatusCode::UNAUTHORIZED)?;

        authenticate_api_key_request(route, &self.0, presented)
            .await
            .map_err(|error| authentication_status(&error))
    }

    async fn authorize<A>(
        &self,
        route: &AuthorizedRoute<P, A>,
        request: &HttpRequest,
    ) -> Result<AuthorizedCaller<P::Identity, A>, StatusCode>
    where
        P::Identity: CallerPermissions<Action = A>,
        A: Clone,
    {
        let presented =
            single_header_text(request, P::HEADER).map_err(|_| StatusCode::UNAUTHORIZED)?;

        authorize_api_key_request(route, &self.0, presented)
            .await
            .map_err(|error| authorization_status(&error))
    }
}

/// The status code that answers a failed authentication.
fn authentication_status<E>(error: &ApiKeyAuthenticationError<E>) -> StatusCode {
    match error {
        ApiKeyAuthenticationError::Verification(ApiKeyVerificationError::Store(_)) => {
            StatusCode::INTERNAL_SERVER_ERROR
        }
        ApiKeyAuthenticationError::MissingKey
        | ApiKeyAuthenticationError::MalformedKey(_)
        | ApiKeyAuthenticationError::Verification(
            ApiKeyVerificationError::UnknownKey
            | ApiKeyVerificationError::Revoked
            | ApiKeyVerificationError::Expired,
        ) => StatusCode::UNAUTHORIZED,
    }
}

/// The status code that answers a failed authorization.
fn authorization_status<E>(error: &ApiKeyAuthorizationError<E>) -> StatusCode {
    match error {
        ApiKeyAuthorizationError::Authentication(error) => authentication_status(error),
        ApiKeyAuthorizationError::ActionDenied => StatusCode::FORBIDDEN,
    }
}

#[cfg(test)]
mod tests {
    use actix_web::test::TestRequest;
    use secure_api::route::Method;

    use super::*;
    use crate::test_support::{Action, MerchantKeys};

    fn request(keys: &[&'static str]) -> HttpRequest {
        let mut request = TestRequest::default();
        for key in keys {
            request = request.append_header(("api-key", *key));
        }
        request.to_http_request()
    }

    #[test]
    fn the_wrapper_authenticates_a_valid_key_and_answers_401_otherwise() {
        actix_web::rt::System::new().block_on(async {
            let credential = ApiKeyHeader(web::Data::new(MerchantKeys::new()));
            let route = AuthenticatedRoute::<MerchantKeys>::new(Method::Get, "/account");

            let valid = request(&["dev_abc"]);
            let caller = credential.authenticate(&route, &valid).await.ok();
            assert_eq!(
                caller.map(|caller| caller.identity().id),
                Some("merchant_a")
            );

            for keys in [&[][..], &["dev_xyz"], &["dev_abc", "dev_abc"]] {
                let checked = credential.authenticate(&route, &request(keys)).await;
                assert_eq!(checked.err(), Some(StatusCode::UNAUTHORIZED), "{keys:?}");
            }
        });
    }

    #[test]
    fn the_wrapper_checks_the_routes_action_and_answers_403_when_it_is_denied() {
        actix_web::rt::System::new().block_on(async {
            let credential = ApiKeyHeader(web::Data::new(MerchantKeys::new()));
            let read = AuthorizedRoute::new(Method::Get, "/account", Action::ReadAccount);
            let close = AuthorizedRoute::new(Method::Delete, "/account", Action::CloseAccount);

            let allowed = credential.authorize(&read, &request(&["dev_abc"])).await;
            let caller = allowed.ok();
            assert_eq!(
                caller.map(|caller| caller.caller().identity().id),
                Some("merchant_a")
            );

            let denied = credential.authorize(&close, &request(&["dev_abc"])).await;
            assert_eq!(denied.err(), Some(StatusCode::FORBIDDEN));

            let no_key = credential.authorize(&close, &request(&[])).await;
            assert_eq!(no_key.err(), Some(StatusCode::UNAUTHORIZED));
        });
    }

    #[test]
    fn a_failed_lookup_is_500_and_every_other_failure_is_401() {
        let lookup_failed = ApiKeyAuthenticationError::Verification(
            ApiKeyVerificationError::Store("database down"),
        );
        assert_eq!(
            authentication_status(&lookup_failed),
            StatusCode::INTERNAL_SERVER_ERROR
        );

        let refused: [ApiKeyAuthenticationError<&str>; 4] = [
            ApiKeyAuthenticationError::MissingKey,
            ApiKeyAuthenticationError::Verification(ApiKeyVerificationError::UnknownKey),
            ApiKeyAuthenticationError::Verification(ApiKeyVerificationError::Revoked),
            ApiKeyAuthenticationError::Verification(ApiKeyVerificationError::Expired),
        ];
        for error in &refused {
            assert_eq!(authentication_status(error), StatusCode::UNAUTHORIZED);
        }
    }

    #[test]
    fn a_failed_lookup_is_still_500() {
        let lookup_failed =
            ApiKeyAuthorizationError::Authentication(ApiKeyAuthenticationError::Verification(
                ApiKeyVerificationError::Store("database down"),
            ));
        assert_eq!(
            authorization_status(&lookup_failed),
            StatusCode::INTERNAL_SERVER_ERROR
        );
    }
}
