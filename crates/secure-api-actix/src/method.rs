//! Converting the core crate's HTTP method into Actix Web's.

use actix_web::http::Method as ActixMethod;
use secure_api::route::Method;

/// The Actix Web method with the same name.
pub(crate) fn actix_method(method: Method) -> ActixMethod {
    match method {
        Method::Get => ActixMethod::GET,
        Method::Post => ActixMethod::POST,
        Method::Put => ActixMethod::PUT,
        Method::Patch => ActixMethod::PATCH,
        Method::Delete => ActixMethod::DELETE,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn each_method_becomes_the_actix_method_of_the_same_name() {
        assert_eq!(actix_method(Method::Get), ActixMethod::GET);
        assert_eq!(actix_method(Method::Post), ActixMethod::POST);
        assert_eq!(actix_method(Method::Put), ActixMethod::PUT);
        assert_eq!(actix_method(Method::Patch), ActixMethod::PATCH);
        assert_eq!(actix_method(Method::Delete), ActixMethod::DELETE);
    }
}
