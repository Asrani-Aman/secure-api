//! Adding a route that needs no credential.

use actix_web::{web, FromRequest, Handler, Responder};
use secure_api::route::PublicRoute;

use crate::routes::Routes;

impl Routes {
    /// Adds a public route together with its handler.
    ///
    /// No check runs before the handler: the route's declaration says anyone
    /// may call it. The handler is served only for the declared method and
    /// path.
    pub fn public<F, Args>(self, route: PublicRoute, handler: F) -> Self
    where
        F: Handler<Args>,
        Args: FromRequest + 'static,
        F::Output: Responder + 'static,
    {
        self.add(route.method(), route.path(), web::to(handler))
    }
}

#[cfg(test)]
mod tests {
    use actix_web::http::StatusCode;
    use actix_web::{test, App};
    use secure_api::route::{Method, PublicRouteKind};

    use super::*;

    async fn health() -> &'static str {
        "ok"
    }

    #[test]
    fn a_public_route_is_served_only_on_its_declared_method_and_path() {
        actix_web::rt::System::new().block_on(async {
            let health_route =
                PublicRoute::new(Method::Get, "/health", PublicRouteKind::HealthCheck);
            let app =
                test::init_service(App::new().configure(|config| {
                    Routes::new().public(health_route, health).register(config)
                }))
                .await;

            let declared = test::TestRequest::get().uri("/health").to_request();
            let response = test::call_service(&app, declared).await;
            assert_eq!(response.status(), StatusCode::OK);
            assert_eq!(test::read_body(response).await, "ok");

            let other_method = test::TestRequest::post().uri("/health").to_request();
            let response = test::call_service(&app, other_method).await;
            assert_eq!(response.status(), StatusCode::METHOD_NOT_ALLOWED);

            let other_path = test::TestRequest::get().uri("/healthz").to_request();
            let response = test::call_service(&app, other_path).await;
            assert_eq!(response.status(), StatusCode::NOT_FOUND);
        });
    }
}
