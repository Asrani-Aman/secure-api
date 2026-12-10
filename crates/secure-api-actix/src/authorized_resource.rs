//! Adding a route whose resource is loaded, and found to belong to the
//! caller, before the handler runs.

use std::future::Future;
use std::rc::Rc;

use actix_web::http::StatusCode;
use actix_web::{web, Error, FromRequest, HttpRequest, HttpResponse, Responder};
use secure_api::action::{AuthorizedCaller, CallerPermissions};
use secure_api::api_key::{authorize_api_key_request, ApiKeyAuthProfile};
use secure_api::resource::{load_resource, ResourceAccessError, ResourceStore};
use secure_api::route::AuthorizedResourceRoute;

use crate::api_key_header::presented_key;
use crate::authorized::authorization_status;
use crate::routes::Routes;

impl Routes {
    /// Adds a route that works on one stored resource, together with its
    /// handler. The resource is loaded for the caller before the handler
    /// runs.
    ///
    /// On each request the key and the action are checked as in
    /// [`Routes::authorized`], with the same answers. Then the resource's id
    /// is read from the path as a `web::Path<S::Id>`, and the resource is
    /// loaded from `store` with [`load_resource`], which also checks that it
    /// belongs to the caller. Only then are the handler's own arguments read
    /// and the handler called.
    ///
    /// A resource that does not exist, one that belongs to someone else, and
    /// an id that cannot be read from the path are all answered
    /// `404 Not Found`, so the answer does not reveal which resources exist.
    /// A failed lookup is answered `500`. The answer has no body.
    ///
    /// The handler takes the proof of the checks, then the loaded resource,
    /// then one Actix extractor. Use `()` for none and a tuple for several.
    ///
    /// `store` must be a value of the storage that the route's type names,
    /// and that storage must be for the profile's identity type. Anything
    /// else is a compile error. A value of another storage has a test in
    /// `src/compile_fail_tests.rs`.
    pub fn authorized_resource<P, A, S, F, Args, Fut, R>(
        self,
        route: AuthorizedResourceRoute<P, A, S>,
        profile: web::Data<P>,
        store: web::Data<S>,
        handler: F,
    ) -> Self
    where
        P: ApiKeyAuthProfile + 'static,
        P::Identity: CallerPermissions<Action = A>,
        A: Clone + 'static,
        S: ResourceStore<Identity = P::Identity> + 'static,
        web::Path<S::Id>: FromRequest,
        F: Fn(AuthorizedCaller<P::Identity, A>, S::Resource, Args) -> Fut + Clone + 'static,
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
            let store = store.clone();
            let handler = handler.clone();

            async move {
                let Ok(presented) = presented_key(&request, P::HEADER) else {
                    return Ok(HttpResponse::new(StatusCode::UNAUTHORIZED));
                };
                let checked_caller =
                    authorize_api_key_request(route.authorization(), profile.get_ref(), presented)
                        .await;
                let caller = match checked_caller {
                    Ok(caller) => caller,
                    Err(error) => return Ok(HttpResponse::new(authorization_status(&error))),
                };

                let mut payload = payload.into_inner();
                let Ok(id) = web::Path::<S::Id>::from_request(&request, &mut payload).await else {
                    return Ok(HttpResponse::new(StatusCode::NOT_FOUND));
                };
                let loaded = load_resource(&caller, &id.into_inner(), store.get_ref()).await;
                let resource = match loaded {
                    Ok(resource) => resource,
                    Err(error) => return Ok(HttpResponse::new(resource_status(&error))),
                };

                let args = Args::from_request(&request, &mut payload)
                    .await
                    .map_err(Into::<Error>::into)?;

                let response = handler(caller, resource, args).await.respond_to(&request);
                Ok::<HttpResponse, Error>(response.map_into_boxed_body())
            }
        };

        self.add(method, path, web::to(checked))
    }
}

/// The status code that answers a resource that was not handed over.
fn resource_status<E>(error: &ResourceAccessError<E>) -> StatusCode {
    match error {
        ResourceAccessError::NotFound | ResourceAccessError::OutOfScope => StatusCode::NOT_FOUND,
        ResourceAccessError::Store(_) => StatusCode::INTERNAL_SERVER_ERROR,
    }
}

#[cfg(test)]
mod tests {
    use actix_web::{test, App};
    use secure_api::route::Method;

    use super::*;
    use crate::test_support::{Action, Merchant, MerchantKeys};

    type Caller = AuthorizedCaller<Merchant, Action>;

    struct Account {
        number: u32,
        owner: &'static str,
    }

    /// Stand-in storage: account 7 belongs to `merchant_a` and account 8 to
    /// `merchant_b`. `find` does not filter by merchant, which a real store
    /// must do, so that these tests also reach the `is_in_scope` check.
    struct AccountStore;

    impl ResourceStore for AccountStore {
        type Identity = Merchant;
        type Id = u32;
        type Resource = Account;
        type Error = String;

        async fn find(
            &self,
            _merchant: &Merchant,
            number: &u32,
        ) -> Result<Option<Account>, String> {
            let owner = match number {
                7 => "merchant_a",
                8 => "merchant_b",
                _ => return Ok(None),
            };
            Ok(Some(Account {
                number: *number,
                owner,
            }))
        }

        fn is_in_scope(&self, merchant: &Merchant, account: &Account) -> bool {
            account.owner == merchant.id
        }
    }

    async fn read_account(caller: Caller, account: Account, _nothing: ()) -> String {
        let reader = caller.caller().identity().id;
        format!(
            "account {} of {} read by {reader}",
            account.number, account.owner
        )
    }

    async fn close_account(_caller: Caller, account: Account, _nothing: ()) -> String {
        format!("closed account {}", account.number)
    }

    type AccountRoute = AuthorizedResourceRoute<MerchantKeys, Action, AccountStore>;

    fn read_account_route() -> AccountRoute {
        AuthorizedResourceRoute::new(Method::Get, "/accounts/{n}", Action::ReadAccount)
    }

    fn close_account_route() -> AccountRoute {
        AuthorizedResourceRoute::new(Method::Delete, "/accounts/{n}", Action::CloseAccount)
    }

    fn routes(config: &mut web::ServiceConfig) {
        let keys = web::Data::new(MerchantKeys::new());
        let accounts = web::Data::new(AccountStore);

        Routes::new()
            .authorized_resource(
                read_account_route(),
                keys.clone(),
                accounts.clone(),
                read_account,
            )
            .authorized_resource(close_account_route(), keys, accounts, close_account)
            .register(config);
    }

    #[test]
    fn the_callers_own_resource_reaches_the_handler() {
        actix_web::rt::System::new().block_on(async {
            let app = test::init_service(App::new().configure(routes)).await;

            let read = test::TestRequest::get()
                .uri("/accounts/7")
                .insert_header(("api-key", "dev_abc"))
                .to_request();
            assert_eq!(
                test::call_and_read_body(&app, read).await,
                "account 7 of merchant_a read by merchant_a"
            );
        });
    }

    #[test]
    fn another_callers_resource_an_unknown_id_and_an_unreadable_id_are_all_404() {
        actix_web::rt::System::new().block_on(async {
            let app = test::init_service(App::new().configure(routes)).await;

            for uri in ["/accounts/8", "/accounts/9", "/accounts/seven"] {
                let read = test::TestRequest::get()
                    .uri(uri)
                    .insert_header(("api-key", "dev_abc"))
                    .to_request();
                let response = test::call_service(&app, read).await;
                assert_eq!(response.status(), StatusCode::NOT_FOUND, "{uri}");
                assert!(test::read_body(response).await.is_empty(), "{uri}");
            }
        });
    }

    #[test]
    fn a_missing_key_is_401_and_a_denied_action_is_403_whatever_the_id() {
        actix_web::rt::System::new().block_on(async {
            let app = test::init_service(App::new().configure(routes)).await;

            for uri in ["/accounts/7", "/accounts/8", "/accounts/seven"] {
                let no_key = test::TestRequest::get().uri(uri).to_request();
                let response = test::call_service(&app, no_key).await;
                assert_eq!(response.status(), StatusCode::UNAUTHORIZED, "{uri}");

                let denied = test::TestRequest::delete()
                    .uri(uri)
                    .insert_header(("api-key", "dev_abc"))
                    .to_request();
                let response = test::call_service(&app, denied).await;
                assert_eq!(response.status(), StatusCode::FORBIDDEN, "{uri}");
            }
        });
    }

    #[test]
    fn a_failed_resource_lookup_is_500() {
        let lookup_failed = ResourceAccessError::Store("database down");
        assert_eq!(
            resource_status(&lookup_failed),
            StatusCode::INTERNAL_SERVER_ERROR
        );
    }
}
