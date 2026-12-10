//! Collecting a service's routes, then registering them with Actix Web.

use actix_web::{web, Route};
use secure_api::route::Method;

use crate::method::actix_method;

/// The routes of a service, collected before Actix Web sees them.
///
/// Add each route with the method for its kind, such as
/// [`public`](Routes::public), then hand them all to Actix Web with
/// [`register`](Routes::register).
///
/// Routes that share a path are served together. A request for a known path
/// with a method that no route declares is answered `405 Method Not Allowed`
/// with an `Allow` header naming the declared methods. A request for an
/// unknown path is answered `404 Not Found`.
///
/// ```
/// use actix_web::App;
/// use secure_api::route::{Method, PublicRoute, PublicRouteKind};
/// use secure_api_actix::Routes;
///
/// async fn health() -> &'static str {
///     "ok"
/// }
///
/// let _app = App::new().configure(|config| {
///     Routes::new()
///         .public(
///             PublicRoute::new(Method::Get, "/health", PublicRouteKind::HealthCheck),
///             health,
///         )
///         .register(config)
/// });
/// ```
#[derive(Default)]
pub struct Routes {
    /// One entry per path, in the order the paths were first added.
    by_path: Vec<(&'static str, Vec<Route>)>,
}

impl Routes {
    /// A collection with no routes.
    pub fn new() -> Self {
        Self::default()
    }

    /// Adds one Actix route under `path`, served only for `method`.
    ///
    /// Every kind of route is added through here, so the method check is
    /// applied in one place.
    pub(crate) fn add(mut self, method: Method, path: &'static str, route: Route) -> Self {
        let route = route.method(actix_method(method));

        match self.by_path.iter_mut().find(|(known, _)| *known == path) {
            Some((_, routes)) => routes.push(route),
            None => self.by_path.push((path, vec![route])),
        }

        self
    }

    /// Registers every collected route with Actix Web.
    ///
    /// Each path becomes one Actix resource that holds one route per
    /// declared method.
    pub fn register(self, config: &mut web::ServiceConfig) {
        for (path, routes) in self.by_path {
            let mut resource = web::resource(path);
            for route in routes {
                resource = resource.route(route);
            }
            config.service(resource);
        }
    }
}

#[cfg(test)]
mod tests {
    use actix_web::http::{header, StatusCode};
    use actix_web::{test, App};
    use secure_api::route::{PublicRoute, PublicRouteKind};

    use super::*;

    async fn health() -> &'static str {
        "ok"
    }

    async fn sign_up() -> &'static str {
        "created"
    }

    async fn sign_in() -> &'static str {
        "signed in"
    }

    #[test]
    fn routes_on_one_path_share_a_resource_and_an_undeclared_method_gets_405() {
        actix_web::rt::System::new().block_on(async {
            let create = PublicRoute::new(Method::Post, "/account", PublicRouteKind::SignUp);
            let check = PublicRoute::new(Method::Get, "/health", PublicRouteKind::HealthCheck);
            let enter = PublicRoute::new(Method::Put, "/account", PublicRouteKind::SignIn);
            let app = test::init_service(App::new().configure(|config| {
                Routes::new()
                    .public(create, sign_up)
                    .public(check, health)
                    .public(enter, sign_in)
                    .register(config)
            }))
            .await;

            let post = test::TestRequest::post().uri("/account").to_request();
            assert_eq!(test::call_and_read_body(&app, post).await, "created");

            let put = test::TestRequest::put().uri("/account").to_request();
            assert_eq!(test::call_and_read_body(&app, put).await, "signed in");

            let undeclared = test::TestRequest::delete().uri("/account").to_request();
            let response = test::call_service(&app, undeclared).await;
            assert_eq!(response.status(), StatusCode::METHOD_NOT_ALLOWED);
            let allow = response.headers().get(header::ALLOW);
            assert_eq!(
                allow.and_then(|value| value.to_str().ok()),
                Some("POST, PUT")
            );
        });
    }
}
