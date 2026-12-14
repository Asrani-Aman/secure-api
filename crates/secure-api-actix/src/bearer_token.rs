//! Reading the signed token a request presents, and checking it.

use actix_web::http::{header, StatusCode};
use actix_web::{web, HttpRequest};
use secure_api::action::{AuthorizedCaller, CallerPermissions};
use secure_api::caller::VerifiedCaller;
use secure_api::jwt::{
    authenticate_jwt_request, authorize_jwt_request, JwtAuthProfile, JwtAuthenticationError,
    JwtAuthorizationError, JwtVerificationError,
};
use secure_api::route::{AuthenticatedRoute, AuthorizedRoute};

use crate::credential::{sealed, RequestCredential};
use crate::header_text::{single_header_text, UnreadableHeader};

/// A signed token (JWT), sent as `Authorization: Bearer <token>`.
///
/// It holds the profile value that the token is checked with:
/// `BearerToken(web::Data::new(tokens))`. The scheme name `Bearer` is
/// accepted in any letter case, followed by one or more spaces and the
/// token. A request with no `Authorization` header, with another scheme,
/// with the header sent twice, or with a value that is not text is answered
/// `401 Unauthorized`.
pub struct BearerToken<P>(pub web::Data<P>);

// Written by hand for the reason given at `ApiKeyHeader`: a profile does not
// need to be `Clone`.
impl<P> Clone for BearerToken<P> {
    fn clone(&self) -> Self {
        Self(self.0.clone())
    }
}

impl<P> sealed::Sealed for BearerToken<P> {}

impl<P: JwtAuthProfile + 'static> RequestCredential for BearerToken<P> {
    type Profile = P;
    type Identity = P::Identity;

    async fn authenticate(
        &self,
        route: &AuthenticatedRoute<P>,
        request: &HttpRequest,
    ) -> Result<VerifiedCaller<P::Identity>, StatusCode> {
        let presented = bearer_token(request).map_err(|_| StatusCode::UNAUTHORIZED)?;

        authenticate_jwt_request(route, &self.0, presented)
            .await
            .map_err(|error| authentication_status(&error))
    }

    async fn authorize<A>(
        &self,
        route: &AuthorizedRoute<P, A>,
        request: &HttpRequest,
    ) -> Result<AuthorizedCaller<P::Identity, A>, StatusCode>
    where
        P::Identity: CallerPermissions<Action = A>,
        A: Clone,
    {
        let presented = bearer_token(request).map_err(|_| StatusCode::UNAUTHORIZED)?;

        authorize_jwt_request(route, &self.0, presented)
            .await
            .map_err(|error| authorization_status(&error))
    }
}

/// The status code that answers a failed authentication.
fn authentication_status<E>(error: &JwtAuthenticationError<E>) -> StatusCode {
    match error {
        JwtAuthenticationError::Verification(JwtVerificationError::Store(_)) => {
            StatusCode::INTERNAL_SERVER_ERROR
        }
        JwtAuthenticationError::MissingToken
        | JwtAuthenticationError::MalformedToken(_)
        | JwtAuthenticationError::Verification(
            JwtVerificationError::InvalidToken
            | JwtVerificationError::Expired
            | JwtVerificationError::UnknownCaller
            | JwtVerificationError::Revoked,
        ) => StatusCode::UNAUTHORIZED,
    }
}

/// The status code that answers a failed authorization.
fn authorization_status<E>(error: &JwtAuthorizationError<E>) -> StatusCode {
    match error {
        JwtAuthorizationError::Authentication(error) => authentication_status(error),
        JwtAuthorizationError::ActionDenied => StatusCode::FORBIDDEN,
    }
}

/// The text after `Bearer` in the request's `Authorization` header, or
/// `None` when the request presents no bearer token: it has no
/// `Authorization` header, or the header names another scheme.
///
/// The text is returned as it was sent. Whether it has the shape of a token
/// is for `secure-api` to say.
fn bearer_token(request: &HttpRequest) -> Result<Option<&str>, UnreadableHeader> {
    let Some(text) = single_header_text(request, header::AUTHORIZATION.as_str())? else {
        return Ok(None);
    };

    // `Bearer` with nothing after it gives an empty token, which the shape
    // check refuses.
    let (scheme, rest) = text.split_once(' ').unwrap_or((text, ""));
    if !scheme.eq_ignore_ascii_case("Bearer") {
        return Ok(None);
    }

    Ok(Some(rest.trim_start_matches(' ')))
}

#[cfg(test)]
mod tests {
    use actix_web::test::TestRequest;
    use secure_api::jwt::JwtError;

    use super::*;

    fn request(authorization: &[&'static str]) -> HttpRequest {
        let mut request = TestRequest::default();
        for value in authorization {
            request = request.append_header((header::AUTHORIZATION, *value));
        }
        request.to_http_request()
    }

    #[test]
    fn reads_the_text_after_the_bearer_scheme_in_any_letter_case() {
        for sent in ["Bearer a.b.c", "bearer a.b.c", "BEARER   a.b.c"] {
            assert_eq!(bearer_token(&request(&[sent])), Ok(Some("a.b.c")), "{sent}");
        }

        // Nothing is trimmed after the token, and nothing is made up when
        // there is no token. The shape check refuses both.
        assert_eq!(
            bearer_token(&request(&["Bearer a.b.c "])),
            Ok(Some("a.b.c "))
        );
        assert_eq!(bearer_token(&request(&["Bearer"])), Ok(Some("")));
    }

    #[test]
    fn no_header_and_another_scheme_present_no_token_and_a_repeated_header_is_refused() {
        assert_eq!(bearer_token(&request(&[])), Ok(None));
        assert_eq!(bearer_token(&request(&["Basic dXNlcjpwYXNz"])), Ok(None));
        assert_eq!(bearer_token(&request(&["Bearera.b.c"])), Ok(None));

        let twice = request(&["Bearer a.b.c", "Bearer d.e.f"]);
        assert_eq!(bearer_token(&twice), Err(UnreadableHeader));
    }

    #[test]
    fn a_failed_lookup_is_500_and_every_other_failure_is_401() {
        let lookup_failed =
            JwtAuthenticationError::Verification(JwtVerificationError::Store("database down"));
        assert_eq!(
            authentication_status(&lookup_failed),
            StatusCode::INTERNAL_SERVER_ERROR
        );

        let refused: [JwtAuthenticationError<&str>; 6] = [
            JwtAuthenticationError::MissingToken,
            JwtAuthenticationError::MalformedToken(JwtError::Empty),
            JwtAuthenticationError::Verification(JwtVerificationError::InvalidToken),
            JwtAuthenticationError::Verification(JwtVerificationError::Expired),
            JwtAuthenticationError::Verification(JwtVerificationError::UnknownCaller),
            JwtAuthenticationError::Verification(JwtVerificationError::Revoked),
        ];
        for error in &refused {
            assert_eq!(authentication_status(error), StatusCode::UNAUTHORIZED);
        }
    }

    #[test]
    fn a_denied_action_is_403_and_a_failed_lookup_is_still_500() {
        let denied = JwtAuthorizationError::<&str>::ActionDenied;
        assert_eq!(authorization_status(&denied), StatusCode::FORBIDDEN);

        let lookup_failed = JwtAuthorizationError::Authentication(
            JwtAuthenticationError::Verification(JwtVerificationError::Store("database down")),
        );
        assert_eq!(
            authorization_status(&lookup_failed),
            StatusCode::INTERNAL_SERVER_ERROR
        );
    }
}
