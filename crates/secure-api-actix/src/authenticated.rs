//! Adding a route that any caller with a valid credential may use.

use std::future::Future;
use std::rc::Rc;

use actix_web::{web, Error, FromRequest, HttpRequest, HttpResponse, Responder};
use secure_api::caller::VerifiedCaller;
use secure_api::route::AuthenticatedRoute;

use crate::credential::RequestCredential;
use crate::routes::Routes;

impl Routes {
    /// Adds a route that requires a valid credential, together with its
    /// handler.
    ///
    /// `credential` says how a request presents the credential, and holds
    /// the profile it is checked with: for an API key,
    /// [`ApiKeyHeader(keys)`](crate::ApiKeyHeader), and for a signed token
    /// `BearerToken(tokens)` (feature `jwt`). On each request the
    /// credential is read and checked. Only when the check passes are the
    /// handler's own arguments read from the request and the handler called.
    /// A request that fails the check is answered `401 Unauthorized`, or
    /// `500` when the lookup itself failed. The answer has no body.
    ///
    /// The handler takes the proof of the check first, then one Actix
    /// extractor. Use `()` for none and a tuple for several.
    ///
    /// `credential` must hold a value of the profile that the route's type
    /// names. Any other credential is a compile error, and so is a route
    /// that declares an action: add that one with [`Routes::authorized`],
    /// which checks the action. Each rule has a test in
    /// `src/compile_fail_tests.rs`.
    pub fn authenticated<C, F, Args, Fut, R>(
        self,
        route: AuthenticatedRoute<C::Profile>,
        credential: C,
        handler: F,
    ) -> Self
    where
        C: RequestCredential,
        C::Profile: 'static,
        F: Fn(VerifiedCaller<C::Identity>, Args) -> Fut + Clone + 'static,
        Args: FromRequest,
        Fut: Future<Output = R>,
        R: Responder,
    {
        let method = route.method();
        let path = route.path();
        let route = Rc::new(route);

        let checked = move |request: HttpRequest, payload: web::Payload| {
            let route = Rc::clone(&route);
            let credential = credential.clone();
            let handler = handler.clone();

            async move {
                let caller = match credential.authenticate(&route, &request).await {
                    Ok(caller) => caller,
                    Err(status) => return Ok(HttpResponse::new(status)),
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

#[cfg(test)]
mod tests {
    use actix_web::http::StatusCode;
    use actix_web::{test, App};
    use secure_api::route::Method;

    use super::*;
    use crate::test_support::{Merchant, MerchantKeys};
    use crate::ApiKeyHeader;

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
            .authenticated(account_route, ApiKeyHeader(keys.clone()), account)
            .authenticated(note_route, ApiKeyHeader(keys), save_note)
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
}
