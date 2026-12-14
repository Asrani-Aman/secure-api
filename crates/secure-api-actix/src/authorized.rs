//! Adding a route whose caller must be allowed to perform the route's action.

use std::future::Future;
use std::rc::Rc;

use actix_web::{web, Error, FromRequest, HttpRequest, HttpResponse, Responder};
use secure_api::action::{AuthorizedCaller, CallerPermissions};
use secure_api::route::AuthorizedRoute;

use crate::credential::RequestCredential;
use crate::routes::Routes;

impl Routes {
    /// Adds a route that requires a valid credential whose caller may perform
    /// the route's action, together with its handler.
    ///
    /// `credential` is as in [`Routes::authenticated`]. On each request the
    /// credential is read and checked, and then the caller's identity is
    /// asked whether it permits the route's action. Only when both checks
    /// pass are the handler's own arguments read from the request and the
    /// handler called. A request without a valid credential is answered
    /// `401 Unauthorized`, a valid credential whose caller may not perform
    /// the action `403 Forbidden`, and a failed lookup `500`. The answer has
    /// no body.
    ///
    /// The handler takes the proof of the checks first, then one Actix
    /// extractor. Use `()` for none and a tuple for several.
    ///
    /// `credential` must hold a value of the profile that the route's type
    /// names. Any other credential is a compile error. The rule has a test
    /// in `src/compile_fail_tests.rs`.
    pub fn authorized<C, A, F, Args, Fut, R>(
        self,
        route: AuthorizedRoute<C::Profile, A>,
        credential: C,
        handler: F,
    ) -> Self
    where
        C: RequestCredential,
        C::Profile: 'static,
        C::Identity: CallerPermissions<Action = A>,
        A: Clone + 'static,
        F: Fn(AuthorizedCaller<C::Identity, A>, Args) -> Fut + Clone + 'static,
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
                let caller = match credential.authorize(&route, &request).await {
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
    use crate::test_support::{Action, Merchant, MerchantKeys};
    use crate::ApiKeyHeader;

    type Caller = AuthorizedCaller<Merchant, Action>;

    async fn read_account(caller: Caller, number: web::Path<u32>) -> String {
        format!("account {} of {}", number, caller.caller().identity().id)
    }

    async fn close_account(_caller: Caller, number: web::Path<u32>) -> String {
        format!("closed account {number}")
    }

    fn read_account_route() -> AuthorizedRoute<MerchantKeys, Action> {
        AuthorizedRoute::new(Method::Get, "/accounts/{n}", Action::ReadAccount)
    }

    fn close_account_route() -> AuthorizedRoute<MerchantKeys, Action> {
        AuthorizedRoute::new(Method::Delete, "/accounts/{n}", Action::CloseAccount)
    }

    fn routes(config: &mut web::ServiceConfig) {
        let keys = web::Data::new(MerchantKeys::new());

        Routes::new()
            .authorized(
                read_account_route(),
                ApiKeyHeader(keys.clone()),
                read_account,
            )
            .authorized(close_account_route(), ApiKeyHeader(keys), close_account)
            .register(config);
    }

    #[test]
    fn a_permitted_action_reaches_the_handler_with_the_authorized_caller() {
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
        });
    }

    #[test]
    fn a_denied_action_is_403_and_a_missing_key_is_401_before_the_handler_arguments_are_read() {
        actix_web::rt::System::new().block_on(async {
            let app = test::init_service(App::new().configure(routes)).await;

            // `seven` is not a number, so the handler's argument cannot be read.
            for uri in ["/accounts/7", "/accounts/seven"] {
                let denied = test::TestRequest::delete()
                    .uri(uri)
                    .insert_header(("api-key", "dev_abc"))
                    .to_request();
                let response = test::call_service(&app, denied).await;
                assert_eq!(response.status(), StatusCode::FORBIDDEN);

                let no_key = test::TestRequest::delete().uri(uri).to_request();
                let response = test::call_service(&app, no_key).await;
                assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
            }
        });
    }
}
