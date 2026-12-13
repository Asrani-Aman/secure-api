//! Authenticating a request that presents a signed token, with no
//! permission check.

use std::fmt;

use super::{
    verify_jwt, JwtAuthProfile, JwtCallerStore, JwtError, JwtVerificationError, UnverifiedJwt,
};
use crate::caller::VerifiedCaller;
use crate::route::AuthenticatedRoute;

/// Why a request was not authenticated.
///
/// `E` is the storage's error type. Suggested HTTP answers: `500` for a
/// failed storage lookup, and `401` for everything else.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum JwtAuthenticationError<E> {
    /// The request carried no token.
    MissingToken,
    /// The request's token does not have an acceptable shape.
    MalformedToken(JwtError),
    /// The token was not verified.
    Verification(JwtVerificationError<E>),
}

impl<E: fmt::Display> fmt::Display for JwtAuthenticationError<E> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MissingToken => write!(f, "the request has no token"),
            Self::MalformedToken(error) => write!(f, "{error}"),
            Self::Verification(error) => write!(f, "{error}"),
        }
    }
}

impl<E: fmt::Debug + fmt::Display> std::error::Error for JwtAuthenticationError<E> {}

/// Authenticates a request to an [`AuthenticatedRoute`] that presents a
/// signed token.
///
/// The route names its profile in its type, and `profile` must be a value of
/// that same type. Only the route's type is used; the route declares nothing
/// else to check. `presented_token` is the token the request sent, with
/// nothing around it such as a `Bearer ` prefix, or `None` if it sent no
/// token. The token is shape-checked and verified.
///
/// The returned [`VerifiedCaller`] says who is calling. No action has been
/// checked for it, so it is not accepted where an
/// [`AuthorizedCaller`](crate::action::AuthorizedCaller) is required.
///
/// The example at [`JwtAuthProfile`] calls this function.
///
/// # What does not compile
///
/// - Passing an [`AuthorizedRoute`](crate::route::AuthorizedRoute). It
///   declares an action, and this function checks none, so the route cannot
///   be sent here to skip its action check.
/// - Checking a route with a profile other than the one the route's type
///   names, even when the two profiles share their storage type and their
///   identity type.
///
/// Each rule has a test in `src/jwt/compile_fail_tests.rs`.
pub async fn authenticate_jwt_request<P>(
    _route: &AuthenticatedRoute<P>,
    profile: &P,
    presented_token: Option<&str>,
) -> Result<VerifiedCaller<P::Identity>, JwtAuthenticationError<<P::Store as JwtCallerStore>::Error>>
where
    P: JwtAuthProfile,
{
    authenticate_presented_token(profile, presented_token).await
}

/// Shape-checks and verifies the token a request presented.
///
/// This is the authentication step that both token route checks start with:
/// [`authenticate_jwt_request`] and
/// [`authorize_jwt_request`](super::authorize_jwt_request). It is a building
/// block for those two, so it is visible only inside `jwt`.
pub(super) async fn authenticate_presented_token<P>(
    profile: &P,
    presented_token: Option<&str>,
) -> Result<VerifiedCaller<P::Identity>, JwtAuthenticationError<<P::Store as JwtCallerStore>::Error>>
where
    P: JwtAuthProfile,
{
    let presented_token = presented_token.ok_or(JwtAuthenticationError::MissingToken)?;
    let token =
        UnverifiedJwt::parse(presented_token).map_err(JwtAuthenticationError::MalformedToken)?;

    verify_jwt(&token, profile.verification_key(), profile.store())
        .await
        .map_err(JwtAuthenticationError::Verification)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::jwt::test_support::{token_for, ReadOnlyUser, UserTokens};
    use crate::route::Method;
    use crate::test_support::run_ready;

    fn check(
        presented_token: Option<&str>,
    ) -> Result<VerifiedCaller<ReadOnlyUser>, JwtAuthenticationError<String>> {
        let route: AuthenticatedRoute<UserTokens> = AuthenticatedRoute::new(Method::Get, "/user");

        run_ready(authenticate_jwt_request(
            &route,
            &UserTokens::new(),
            presented_token,
        ))
    }

    #[test]
    fn a_valid_token_gives_a_verified_caller() {
        let caller = check(Some(token_for(7).expose_secret())).unwrap();

        assert_eq!(caller.identity().name, "user_7");
    }

    #[test]
    fn a_request_without_a_token_is_stopped() {
        let error = check(None).unwrap_err();

        assert_eq!(error, JwtAuthenticationError::MissingToken);
    }

    #[test]
    fn a_token_with_a_bad_shape_is_stopped() {
        let error = check(Some("only.two")).unwrap_err();

        assert_eq!(
            error,
            JwtAuthenticationError::MalformedToken(JwtError::NotThreeParts)
        );
    }

    #[test]
    fn a_token_of_a_revoked_caller_is_stopped() {
        let error = check(Some(token_for(8).expose_secret())).unwrap_err();

        assert_eq!(
            error,
            JwtAuthenticationError::Verification(JwtVerificationError::Revoked)
        );
    }
}
