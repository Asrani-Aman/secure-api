//! Adding a route that any caller with a valid credential may use.

use std::future::Future;
use std::rc::Rc;

use actix_web::http::StatusCode;
use actix_web::{web, Error, FromRequest, HttpRequest, HttpResponse, Responder};
use secure_api::api_key::{
    authenticate_api_key_request, ApiKeyAuthProfile, ApiKeyAuthenticationError,
    ApiKeyVerificationError,
};
use secure_api::caller::VerifiedCaller;
use secure_api::route::AuthenticatedRoute;

use crate::api_key_header::presented_key;
use crate::routes::Routes;

impl Routes {
    /// Adds a route that requires a valid API key, together with its handler.
    ///
    /// On each request the key is read from the profile's header and checked
    /// with `profile`. Only when the check passes are the handler's own
    /// arguments read from the request and the handler called. A request that
    /// fails the check is answered `401 Unauthorized`, or `500` when the key
    /// lookup itself failed. The answer has no body.
    ///
    /// The handler takes the proof of the check first, then one Actix
    /// extractor. Use `()` for none and a tuple for several.
    ///
    /// `profile` must be a value of the profile that the route's type names.
    /// Any other value is a compile error, and so is a route that declares an
    /// action: add that one with [`Routes::authorized`], which checks the
    /// action. Each rule has a test in `src/compile_fail_tests.rs`.
    pub fn authenticated<P, F, Args, Fut, R>(
        self,
        route: AuthenticatedRoute<P>,
        profile: web::Data<P>,
        handler: F,
    ) -> Self
    where
        P: ApiKeyAuthProfile + 'static,
        F: Fn(VerifiedCaller<P::Identity>, Args) -> Fut + Clone + 'static,
        Args: FromRequest,
        Fut: Future<Output = R>,
        R: Responder,
    {
        let method = route.method();
        let path = route.path();
        let route = Rc::new(route);

        let checked = move |request: HttpRequest, payload: web::Payload| {
            let route = Rc::clone(&route);
            let profile = profile.clone();
            let handler = handler.clone();

            async move {
                let Ok(presented) = presented_key(&request, P::HEADER) else {
                    return Ok(HttpResponse::new(StatusCode::UNAUTHORIZED));
                };
                let checked_caller =
                    authenticate_api_key_request(&route, profile.get_ref(), presented).await;
                let caller = match checked_caller {
                    Ok(caller) => caller,
                    Err(error) => return Ok(HttpResponse::new(authentication_status(&error))),
                };

                let mut payload = payload.into_inner();
                let args = Args::from_request(&request, &mut payload)
                    .await
                    .map_err(Into::<Error>::into)?;

                let response = handler(caller, args).await.respond_to(&request);
                Ok::<HttpResponse, Error>(response.map_into_boxed_body())
            }
        };

        self.add(method, path, web::to(checked))
    }
}

/// The status code that answers a failed authentication.
pub(crate) fn authentication_status<E>(error: &ApiKeyAuthenticationError<E>) -> StatusCode {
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

#[cfg(test)]
mod tests {
    use actix_web::{test, App};
    use secure_api::route::Method;

    use super::*;
    use crate::test_support::{Merchant, MerchantKeys};

    async fn account(caller: VerifiedCaller<Merchant>, number: web::Path<u32>) -> String {
        format!("account {} of {}", number, caller.identity().id)
    }

    async fn save_note(_caller: VerifiedCaller<Merchant>, note: String) -> String {
        format!("saved: {note}")
    }

    fn routes(config: &mut web::ServiceConfig) {
        let keys = web::Data::new(MerchantKeys::new());
        let account_route = AuthenticatedRoute::<MerchantKeys>::new(Method::Get, "/accounts/{n}");
        let note_route = AuthenticatedRoute::<MerchantKeys>::new(Method::Post, "/notes");

        Routes::new()
            .authenticated(account_route, keys.clone(), account)
            .authenticated(note_route, keys, save_note)
            .register(config);
    }

    #[test]
    fn a_valid_key_reaches_the_handler_with_the_caller_and_the_request() {
        actix_web::rt::System::new().block_on(async {
            let app = test::init_service(App::new().configure(routes)).await;

            let read = test::TestRequest::get()
                .uri("/accounts/7")
                .insert_header(("api-key", "dev_abc"))
                .to_request();
            assert_eq!(
                test::call_and_read_body(&app, read).await,
                "account 7 of merchant_a"
            );

            let write = test::TestRequest::post()
                .uri("/notes")
                .insert_header(("api-key", "dev_abc"))
                .set_payload("hello")
                .to_request();
            assert_eq!(test::call_and_read_body(&app, write).await, "saved: hello");
        });
    }

    #[test]
    fn without_a_valid_key_the_answer_is_401_before_the_handler_arguments_are_read() {
        actix_web::rt::System::new().block_on(async {
            let app = test::init_service(App::new().configure(routes)).await;

            let no_key = test::TestRequest::get().uri("/accounts/7");
            let unknown_key = test::TestRequest::get()
                .uri("/accounts/7")
                .insert_header(("api-key", "dev_xyz"));
            let two_keys = test::TestRequest::get()
                .uri("/accounts/7")
                .append_header(("api-key", "dev_abc"))
                .append_header(("api-key", "dev_xyz"));
            // `seven` is not a number, so the handler's argument cannot be read.
            let no_key_bad_argument = test::TestRequest::get().uri("/accounts/seven");

            for request in [no_key, unknown_key, two_keys, no_key_bad_argument] {
                let response = test::call_service(&app, request.to_request()).await;
                assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
            }

            // With a valid key the same bad argument is Actix Web's to answer.
            let valid_key_bad_argument = test::TestRequest::get()
                .uri("/accounts/seven")
                .insert_header(("api-key", "dev_abc"))
                .to_request();
            let response = test::call_service(&app, valid_key_bad_argument).await;
            assert_eq!(response.status(), StatusCode::NOT_FOUND);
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
}
