//! Running a route's policy for a request that presents a signed token.

use std::fmt;

use super::authenticate::authenticate_presented_token;
use super::{JwtAuthProfile, JwtAuthenticationError, JwtCallerStore};
use crate::action::{authorize_action, AuthorizedCaller, CallerPermissions};
use crate::route::AuthorizedRoute;

/// Why a request to an [`AuthorizedRoute`] was stopped before its handler.
///
/// `E` is the storage's error type. Suggested HTTP answers: the ones listed
/// at [`JwtAuthenticationError`] for [`Self::Authentication`], and `403` for
/// [`Self::ActionDenied`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum JwtAuthorizationError<E> {
    /// The request was not authenticated.
    Authentication(JwtAuthenticationError<E>),
    /// The token is valid, but its identity may not perform the route's
    /// action.
    ActionDenied,
}

impl<E: fmt::Display> fmt::Display for JwtAuthorizationError<E> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Authentication(error) => write!(f, "{error}"),
            Self::ActionDenied => write!(f, "the caller is not allowed to perform this action"),
        }
    }
}

impl<E: fmt::Debug + fmt::Display> std::error::Error for JwtAuthorizationError<E> {}

/// Runs `route`'s policy for a request that presents a signed token.
///
/// `route` names its profile in its type, and `profile` must be a value of
/// that same type. The profile supplies the key and the storage for that
/// kind of caller. `presented_token` is the token the request sent, with
/// nothing around it such as a `Bearer ` prefix, or `None` if it sent no
/// token. The token is shape-checked and verified, and the resulting caller
/// is checked against the action the route declares. The returned
/// [`AuthorizedCaller`] is what a handler for this route should require as
/// an argument.
///
/// The example at [`JwtAuthProfile`] calls this function.
///
/// # What does not compile
///
/// - Checking a route with a profile other than the one the route's type
///   names, even when the two profiles share their storage type and their
///   identity type.
/// - Passing an [`AuthenticatedRoute`](crate::route::AuthenticatedRoute),
///   which declares no action. It goes through
///   [`authenticate_jwt_request`](super::authenticate_jwt_request).
///
/// Each rule has a test in `src/jwt/compile_fail_tests.rs`.
pub async fn authorize_jwt_request<P, A>(
    route: &AuthorizedRoute<P, A>,
    profile: &P,
    presented_token: Option<&str>,
) -> Result<
    AuthorizedCaller<P::Identity, A>,
    JwtAuthorizationError<<P::Store as JwtCallerStore>::Error>,
>
where
    P: JwtAuthProfile,
    P::Identity: CallerPermissions<Action = A>,
    A: Clone,
{
    let caller = authenticate_presented_token(profile, presented_token)
        .await
        .map_err(JwtAuthorizationError::Authentication)?;

    authorize_action(caller, route.action().clone())
        .map_err(|_| JwtAuthorizationError::ActionDenied)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::jwt::test_support::{token_for, Action, ReadOnlyUser, UserTokens};
    use crate::route::Method;
    use crate::test_support::run_ready;

    fn read_route() -> AuthorizedRoute<UserTokens, Action> {
        AuthorizedRoute::new(Method::Get, "/payments/{payment_id}", Action::ReadPayment)
    }

    fn refund_route() -> AuthorizedRoute<UserTokens, Action> {
        AuthorizedRoute::new(
            Method::Post,
            "/payments/{payment_id}/refund",
            Action::RefundPayment,
        )
    }

    fn check(
        route: &AuthorizedRoute<UserTokens, Action>,
        presented_token: Option<&str>,
    ) -> Result<AuthorizedCaller<ReadOnlyUser, Action>, JwtAuthorizationError<String>> {
        run_ready(authorize_jwt_request(
            route,
            &UserTokens::new(),
            presented_token,
        ))
    }

    #[test]
    fn a_valid_token_is_authorized_for_the_action_the_route_declares() {
        let authorized = check(&read_route(), Some(token_for(7).expose_secret())).unwrap();

        assert_eq!(authorized.caller().identity().name, "user_7");
        assert_eq!(authorized.action(), &Action::ReadPayment);
    }

    #[test]
    fn a_request_without_a_token_is_stopped() {
        let error = check(&read_route(), None).unwrap_err();

        assert_eq!(
            error,
            JwtAuthorizationError::Authentication(JwtAuthenticationError::MissingToken)
        );
    }

    #[test]
    fn a_valid_token_is_stopped_when_its_identity_may_not_perform_the_action() {
        let error = check(&refund_route(), Some(token_for(7).expose_secret())).unwrap_err();

        assert_eq!(error, JwtAuthorizationError::ActionDenied);
    }
}
