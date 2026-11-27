//! Describing a route together with its security policy.
//!
//! A [`Route`] can only be created through [`Route::protected`] or
//! [`Route::public`], and both require the policy. A web-framework adapter
//! that registers only [`Route`] values therefore cannot expose a route whose
//! policy nobody wrote down.
//!
//! ```
//! use secure_api::route::{Credential, Method, Route};
//!
//! enum Action {
//!     ReadPayment,
//! }
//!
//! let read_payment = Route::protected(
//!     Method::Get,
//!     "/payments/{payment_id}",
//!     Credential::ApiKey,
//!     Action::ReadPayment,
//!     "payment",
//! );
//! let health: Route<Action> = Route::public(Method::Get, "/health", "liveness probe");
//!
//! assert!(!read_payment.is_public());
//! assert!(health.is_public());
//! ```
//!
//! Filling in the fields directly, to get around the constructors, does not
//! compile:
//!
//! ```compile_fail
//! use secure_api::route::{Method, Route, RoutePolicy};
//!
//! struct Action;
//!
//! let route: Route<Action> = Route {
//!     method: Method::Get,
//!     path: "/payments/{payment_id}",
//!     policy: RoutePolicy::Protected {
//!         credentials: Vec::new(),
//!         action: Action,
//!         resource: "payment",
//!     },
//! };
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

/// What a route requires from its caller.
///
/// `A` is the application's action type.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RoutePolicy<A> {
    /// Anyone may call the route, with no credential.
    Public {
        /// Why the route needs no credential.
        reason: &'static str,
    },
    /// The caller must present a credential and be allowed to act.
    Protected {
        /// The kinds of credential the route accepts.
        credentials: Vec<Credential>,
        /// The action the caller must be permitted to perform.
        action: A,
        /// The kind of resource the route reads or changes.
        resource: &'static str,
    },
}

/// One route and its security policy.
///
/// `A` is the application's action type.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Route<A> {
    method: Method,
    path: &'static str,
    policy: RoutePolicy<A>,
}

impl<A> Route<A> {
    /// Describes a route that requires a credential.
    ///
    /// The caller must present a `credential`, be permitted to perform
    /// `action`, and may only reach the `resource` kind within its own scope.
    pub fn protected(
        method: Method,
        path: &'static str,
        credential: Credential,
        action: A,
        resource: &'static str,
    ) -> Self {
        Self {
            method,
            path,
            policy: RoutePolicy::Protected {
                credentials: vec![credential],
                action,
                resource,
            },
        }
    }

    /// Describes a route that anyone may call, and records why.
    pub fn public(method: Method, path: &'static str, reason: &'static str) -> Self {
        Self {
            method,
            path,
            policy: RoutePolicy::Public { reason },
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

    /// What the route requires from its caller.
    pub fn policy(&self) -> &RoutePolicy<A> {
        &self.policy
    }

    /// Returns `true` if the route needs no credential.
    pub fn is_public(&self) -> bool {
        matches!(self.policy, RoutePolicy::Public { .. })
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
        let route = Route::protected(
            Method::Get,
            "/payments/{payment_id}",
            Credential::ApiKey,
            Action::ReadPayment,
            "payment",
        );

        assert_eq!(route.method(), Method::Get);
        assert_eq!(route.path(), "/payments/{payment_id}");
        assert!(!route.is_public());
        assert_eq!(
            route.policy(),
            &RoutePolicy::Protected {
                credentials: vec![Credential::ApiKey],
                action: Action::ReadPayment,
                resource: "payment",
            }
        );
    }

    #[test]
    fn a_public_route_records_why_it_is_public() {
        let route: Route<Action> = Route::public(Method::Get, "/health", "liveness probe");

        assert_eq!(route.method(), Method::Get);
        assert_eq!(route.path(), "/health");
        assert!(route.is_public());
        assert_eq!(
            route.policy(),
            &RoutePolicy::Public {
                reason: "liveness probe"
            }
        );
    }
}
