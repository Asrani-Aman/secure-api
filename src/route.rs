//! Describing a route together with its security policy.
//!
//! There are two kinds of route, and each has its own type:
//!
//! - A [`ProtectedRoute`] requires a credential, and names the action and
//!   the kind of resource. The request checks accept only this type.
//! - A [`PublicRoute`] requires no credential. It must say which
//!   [`PublicRouteKind`] it is.
//!
//! Each can only be created through its `new` function, which requires the
//! whole policy. A web-framework adapter that registers only these two types
//! therefore cannot expose a route whose policy nobody wrote down.
//!
//! ```
//! use secure_api::route::{Credential, Method, ProtectedRoute, PublicRoute, PublicRouteKind};
//!
//! enum Action {
//!     ReadPayment,
//! }
//!
//! let read_payment = ProtectedRoute::new(
//!     Method::Get,
//!     "/payments/{payment_id}",
//!     Credential::ApiKey,
//!     Action::ReadPayment,
//!     "payment",
//! );
//! let health = PublicRoute::new(Method::Get, "/health", PublicRouteKind::HealthCheck);
//!
//! assert_eq!(read_payment.resource(), "payment");
//! assert_eq!(health.kind(), PublicRouteKind::HealthCheck);
//! ```
//!
//! Filling in the fields directly, to get around `new`, does not compile:
//!
//! ```compile_fail
//! use secure_api::route::{Method, ProtectedRoute};
//!
//! struct Action;
//!
//! let route = ProtectedRoute {
//!     method: Method::Get,
//!     path: "/payments/{payment_id}",
//!     credentials: Vec::new(),
//!     action: Action,
//!     resource: "payment",
//! };
//! ```
//!
//! The kinds of public route are a fixed list. There is no kind that takes
//! free text, so this does not compile either:
//!
//! ```compile_fail
//! use secure_api::route::{Method, PublicRoute, PublicRouteKind};
//!
//! let export = PublicRoute::new(
//!     Method::Get,
//!     "/export",
//!     PublicRouteKind::Other("internal tool"),
//! );
//! ```

/// The HTTP method of a route.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Method {
    /// `GET`
    Get,
    /// `POST`
    Post,
    /// `PUT`
    Put,
    /// `PATCH`
    Patch,
    /// `DELETE`
    Delete,
}

/// A kind of credential a route accepts as proof of who is calling.
///
/// More kinds are added as this crate gains verification methods.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Credential {
    /// An API key, verified by [`crate::api_key::verify_api_key`].
    ApiKey,
}

/// A route that requires a credential, and its security policy.
///
/// `A` is the application's action type.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProtectedRoute<A> {
    method: Method,
    path: &'static str,
    credentials: Vec<Credential>,
    action: A,
    resource: &'static str,
}

impl<A> ProtectedRoute<A> {
    /// Describes a route that requires a credential.
    ///
    /// The caller must present a `credential`, be permitted to perform
    /// `action`, and may only reach the `resource` kind within its own scope.
    pub fn new(
        method: Method,
        path: &'static str,
        credential: Credential,
        action: A,
        resource: &'static str,
    ) -> Self {
        Self {
            method,
            path,
            credentials: vec![credential],
            action,
            resource,
        }
    }

    /// The route's HTTP method.
    pub fn method(&self) -> Method {
        self.method
    }

    /// The route's path pattern, such as `/payments/{payment_id}`.
    pub fn path(&self) -> &'static str {
        self.path
    }

    /// The kinds of credential the route accepts.
    pub fn credentials(&self) -> &[Credential] {
        &self.credentials
    }

    /// The action the caller must be permitted to perform.
    pub fn action(&self) -> &A {
        &self.action
    }

    /// The kind of resource the route reads or changes.
    pub fn resource(&self) -> &'static str {
        self.resource
    }
}

/// Why a route may be called without a credential.
///
/// The list is fixed by this crate on purpose. No kind takes free text, so
/// an application cannot make a route public by writing a sentence: a new
/// kind of public route is a change to this crate.
///
/// The kind is a label. This crate cannot check that a route marked
/// [`Self::HealthCheck`] really is one. The label lets every public route be
/// listed and reviewed by kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum PublicRouteKind {
    /// Reports whether the service is running, and nothing about any caller
    /// or customer.
    HealthCheck,
    /// Creates an account for someone who has no credential yet.
    SignUp,
    /// Exchanges a login, such as an e-mail address and a password, for a
    /// credential. The handler checks the login itself.
    SignIn,
}

/// A route that anyone may call, with no credential.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PublicRoute {
    method: Method,
    path: &'static str,
    kind: PublicRouteKind,
}

impl PublicRoute {
    /// Describes a route that needs no credential, and records which kind of
    /// public route it is.
    pub fn new(method: Method, path: &'static str, kind: PublicRouteKind) -> Self {
        Self { method, path, kind }
    }

    /// The route's HTTP method.
    pub fn method(&self) -> Method {
        self.method
    }

    /// The route's path pattern, such as `/health`.
    pub fn path(&self) -> &'static str {
        self.path
    }

    /// Which kind of public route this is.
    pub fn kind(&self) -> PublicRouteKind {
        self.kind
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Debug, Clone, PartialEq)]
    enum Action {
        ReadPayment,
    }

    #[test]
    fn a_protected_route_records_its_whole_policy() {
        let route = ProtectedRoute::new(
            Method::Get,
            "/payments/{payment_id}",
            Credential::ApiKey,
            Action::ReadPayment,
            "payment",
        );

        assert_eq!(route.method(), Method::Get);
        assert_eq!(route.path(), "/payments/{payment_id}");
        assert_eq!(route.credentials(), [Credential::ApiKey]);
        assert_eq!(route.action(), &Action::ReadPayment);
        assert_eq!(route.resource(), "payment");
    }

    #[test]
    fn a_public_route_records_its_kind() {
        let route = PublicRoute::new(Method::Post, "/user/signin", PublicRouteKind::SignIn);

        assert_eq!(route.method(), Method::Post);
        assert_eq!(route.path(), "/user/signin");
        assert_eq!(route.kind(), PublicRouteKind::SignIn);
    }
}
