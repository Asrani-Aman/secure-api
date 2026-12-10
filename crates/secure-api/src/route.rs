//! Describing a route together with its security policy.
//!
//! There are four kinds of route, and each has its own type:
//!
//! - An [`AuthorizedRoute`] requires a credential and a permission. Its type
//!   names the profile, which is the kind of caller it accepts, and its value
//!   names the action. The check that gives an
//!   [`AuthorizedCaller`](crate::action::AuthorizedCaller) accepts only this
//!   type.
//! - An [`AuthorizedResourceRoute`] is an authorized route whose handler
//!   works on one stored resource. Its type also names the storage that
//!   resource is loaded from.
//! - An [`AuthenticatedRoute`] requires a credential and nothing more. Its
//!   type names the profile. It declares no action and no resource.
//! - A [`PublicRoute`] requires no credential. It must say which
//!   [`PublicRouteKind`] it is.
//!
//! Each can only be created through its `new` function, which requires the
//! whole policy. A web-framework adapter that registers only these four
//! types therefore cannot expose a route whose policy nobody wrote down.
//!
//! ```
//! use secure_api::route::{
//!     AuthenticatedRoute, AuthorizedResourceRoute, AuthorizedRoute, Method, PublicRoute,
//!     PublicRouteKind,
//! };
//!
//! enum Action {
//!     CreatePayment,
//!     ReadPayment,
//! }
//!
//! // Stands in for the application's profile for merchants. A full profile
//! // is shown at `secure_api::api_key::authorize_api_key_request`.
//! struct MerchantKeys;
//!
//! // Stands in for the application's storage of payments: a type that
//! // implements `secure_api::resource::ResourceStore`.
//! struct PaymentStore;
//!
//! let create_payment: AuthorizedRoute<MerchantKeys, Action> =
//!     AuthorizedRoute::new(Method::Post, "/payments", Action::CreatePayment);
//! let read_payment: AuthorizedResourceRoute<MerchantKeys, Action, PaymentStore> =
//!     AuthorizedResourceRoute::new(Method::Get, "/payments/{payment_id}", Action::ReadPayment);
//! let own_account: AuthenticatedRoute<MerchantKeys> =
//!     AuthenticatedRoute::new(Method::Get, "/account");
//! let health = PublicRoute::new(Method::Get, "/health", PublicRouteKind::HealthCheck);
//!
//! assert_eq!(create_payment.path(), "/payments");
//! assert_eq!(read_payment.path(), "/payments/{payment_id}");
//! assert_eq!(own_account.path(), "/account");
//! assert_eq!(health.kind(), PublicRouteKind::HealthCheck);
//! ```
//!
//! Filling in the fields directly, to get around `new`, does not compile:
//!
//! ```compile_fail
//! use std::marker::PhantomData;
//!
//! use secure_api::route::{AuthorizedRoute, Method};
//!
//! struct Action;
//! struct MerchantKeys;
//!
//! let route: AuthorizedRoute<MerchantKeys, Action> = AuthorizedRoute {
//!     method: Method::Get,
//!     path: "/payments/{payment_id}",
//!     action: Action,
//!     profile: PhantomData,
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

use std::marker::PhantomData;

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

/// A route that requires a credential and a permission, and its security policy.
///
/// `P` is the profile: the application's type for one kind of caller, such
/// as its merchants. It says which credential the route accepts and whose
/// keys are looked up. `A` is the application's action type.
///
/// The route holds the profile's type and no profile value. A route is
/// declared once, when the service starts, while the value that owns the
/// storage may be built later, even per request. The value is passed to the
/// check, which accepts only the profile type the route names.
pub struct AuthorizedRoute<P, A> {
    method: Method,
    path: &'static str,
    action: A,
    profile: PhantomData<fn() -> P>,
}

impl<P, A> AuthorizedRoute<P, A> {
    /// Describes a route that requires a credential and a permission.
    ///
    /// The caller must present the credential of profile `P` and be
    /// permitted to perform `action`.
    ///
    /// No argument mentions `P`, so write it in the route's type, as in
    /// `let route: AuthorizedRoute<MerchantKeys, Action> = AuthorizedRoute::new(..)`.
    pub fn new(method: Method, path: &'static str, action: A) -> Self {
        Self {
            method,
            path,
            action,
            profile: PhantomData,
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

    /// The action the caller must be permitted to perform.
    pub fn action(&self) -> &A {
        &self.action
    }
}

/// An [`AuthorizedRoute`] whose handler works on one stored resource, such
/// as the payment named in the path.
///
/// `P` and `A` are the profile and the action type, as in
/// [`AuthorizedRoute`]. `S` is the application's storage for that kind of
/// resource: a type that implements
/// [`ResourceStore`](crate::resource::ResourceStore). The route holds the
/// storage's type and no storage value, for the same reason it holds no
/// profile value.
///
/// Choosing this type instead of [`AuthorizedRoute`] is how a route declares
/// that the resource must be loaded, and found to belong to the caller,
/// before the handler runs. This crate cannot tell from a path such as
/// `/payments/{payment_id}` that the check is needed.
pub struct AuthorizedResourceRoute<P, A, S> {
    authorization: AuthorizedRoute<P, A>,
    store: PhantomData<fn() -> S>,
}

impl<P, A, S> AuthorizedResourceRoute<P, A, S> {
    /// Describes a route that requires a credential and works on one
    /// resource from storage `S`.
    ///
    /// The arguments are those of [`AuthorizedRoute::new`]. No argument
    /// mentions `P` or `S`, so write them in the route's type, as in
    /// `let route: AuthorizedResourceRoute<MerchantKeys, Action, PaymentStore> = AuthorizedResourceRoute::new(..)`.
    pub fn new(method: Method, path: &'static str, action: A) -> Self {
        Self {
            authorization: AuthorizedRoute::new(method, path, action),
            store: PhantomData,
        }
    }

    /// The route's HTTP method.
    pub fn method(&self) -> Method {
        self.authorization.method()
    }

    /// The route's path pattern, such as `/payments/{payment_id}`.
    pub fn path(&self) -> &'static str {
        self.authorization.path()
    }

    /// The credential and action part of the policy, in the form that
    /// [`authorize_api_key_request`](crate::api_key::authorize_api_key_request)
    /// accepts.
    pub fn authorization(&self) -> &AuthorizedRoute<P, A> {
        &self.authorization
    }
}

/// A route that requires a credential and nothing more.
///
/// `P` is the profile, as in [`AuthorizedRoute`]. The route declares no
/// action and no resource, so no permission is checked for it: every caller
/// of kind `P` with a valid credential may call it. Use it where that is the
/// whole rule, such as a route that returns the caller's own account.
pub struct AuthenticatedRoute<P> {
    method: Method,
    path: &'static str,
    profile: PhantomData<fn() -> P>,
}

impl<P> AuthenticatedRoute<P> {
    /// Describes a route that requires the credential of profile `P`.
    ///
    /// No argument mentions `P`, so write it in the route's type, as in
    /// `let route: AuthenticatedRoute<MerchantKeys> = AuthenticatedRoute::new(..)`.
    pub fn new(method: Method, path: &'static str) -> Self {
        Self {
            method,
            path,
            profile: PhantomData,
        }
    }

    /// The route's HTTP method.
    pub fn method(&self) -> Method {
        self.method
    }

    /// The route's path pattern, such as `/account`.
    pub fn path(&self) -> &'static str {
        self.path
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

    /// Stands in for an application's profile type.
    struct MerchantKeys;

    #[test]
    fn an_authorized_route_records_its_whole_policy() {
        let route: AuthorizedRoute<MerchantKeys, Action> =
            AuthorizedRoute::new(Method::Get, "/payments/{payment_id}", Action::ReadPayment);

        assert_eq!(route.method(), Method::Get);
        assert_eq!(route.path(), "/payments/{payment_id}");
        assert_eq!(route.action(), &Action::ReadPayment);
    }

    #[test]
    fn an_authorized_resource_route_records_its_whole_policy() {
        /// Stands in for an application's storage of payments.
        struct PaymentStore;

        let route: AuthorizedResourceRoute<MerchantKeys, Action, PaymentStore> =
            AuthorizedResourceRoute::new(
                Method::Get,
                "/payments/{payment_id}",
                Action::ReadPayment,
            );

        assert_eq!(route.method(), Method::Get);
        assert_eq!(route.path(), "/payments/{payment_id}");
        assert_eq!(route.authorization().action(), &Action::ReadPayment);
    }

    #[test]
    fn an_authenticated_route_records_its_method_and_path() {
        let route: AuthenticatedRoute<MerchantKeys> =
            AuthenticatedRoute::new(Method::Get, "/account");

        assert_eq!(route.method(), Method::Get);
        assert_eq!(route.path(), "/account");
    }

    #[test]
    fn a_public_route_records_its_kind() {
        let route = PublicRoute::new(Method::Post, "/user/signin", PublicRouteKind::SignIn);

        assert_eq!(route.method(), Method::Post);
        assert_eq!(route.path(), "/user/signin");
        assert_eq!(route.kind(), PublicRouteKind::SignIn);
    }
}
