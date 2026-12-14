//! How a request presents a credential, and how that credential is checked.

use std::future::Future;

use actix_web::http::StatusCode;
use actix_web::HttpRequest;
use secure_api::action::{AuthorizedCaller, CallerPermissions};
use secure_api::caller::VerifiedCaller;
use secure_api::route::{AuthenticatedRoute, AuthorizedRoute};

/// Keeps [`RequestCredential`] closed to other crates.
///
/// `Sealed` is a public trait in a module that other crates cannot name.
/// `RequestCredential` requires it, so only a type of this crate can
/// implement `RequestCredential`.
pub(crate) mod sealed {
    pub trait Sealed {}
}

/// One way a request can present the credential of one profile.
///
/// A value of an implementing type holds a profile value. It knows where the
/// credential sits in a request, reads it from there, and hands it to the
/// `secure-api` check for that kind of credential.
/// [`ApiKeyHeader`](crate::ApiKeyHeader) is the implementation for API keys.
/// With the `jwt` feature, `BearerToken` is the one for signed tokens.
///
/// An application does not implement this trait, and cannot: the trait is
/// sealed. An implementation written by an application could name one
/// profile as its [`Profile`](Self::Profile) and check requests with
/// another, and a route declared for the first profile would accept it. The
/// test is in `src/compile_fail_tests.rs`.
///
/// Both methods answer a refused request with the status code to send.
/// A value is cloned once for each request, so cloning must be cheap.
pub trait RequestCredential: sealed::Sealed + Clone + 'static {
    /// The profile the credential is checked with. A route accepts this
    /// credential only when the route's type names this profile.
    type Profile;

    /// Who a verified credential belongs to.
    type Identity;

    /// Reads the credential from `request` and authenticates it for `route`.
    fn authenticate(
        &self,
        route: &AuthenticatedRoute<Self::Profile>,
        request: &HttpRequest,
    ) -> impl Future<Output = Result<VerifiedCaller<Self::Identity>, StatusCode>>;

    /// Reads the credential from `request`, authenticates it, and checks the
    /// action that `route` declares.
    fn authorize<A>(
        &self,
        route: &AuthorizedRoute<Self::Profile, A>,
        request: &HttpRequest,
    ) -> impl Future<Output = Result<AuthorizedCaller<Self::Identity, A>, StatusCode>>
    where
        Self::Identity: CallerPermissions<Action = A>,
        A: Clone;
}
