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
    use actix_web::{test, App};
    use secure_api::jwt::JwtError;
    use secure_api::route::Method;

    use super::*;
    use crate::test_support::jwt::{in_one_hour, signed_token, token_for, MerchantTokens, SECRET};
    use crate::test_support::{Action, Merchant};
    use crate::Routes;

    fn request(authorization: &[&str]) -> HttpRequest {
        let mut request = test::TestRequest::default();
        for value in authorization {
            request = request.append_header((header::AUTHORIZATION, *value));
        }
        request.to_http_request()
    }

    fn bearer(token: &str) -> String {
        format!("Bearer {token}")
    }

    #[test]
    fn the_wrapper_authenticates_a_valid_token_and_answers_401_otherwise() {
        actix_web::rt::System::new().block_on(async {
            let credential = BearerToken(web::Data::new(MerchantTokens::new()));
            let route = AuthenticatedRoute::<MerchantTokens>::new(Method::Get, "/account");

            let valid = bearer(&token_for(1));
            let checked = credential.authenticate(&route, &request(&[&valid])).await;
            assert_eq!(
                checked.ok().map(|caller| caller.identity().id),
                Some("merchant_a")
            );

            // Each of these differs from the valid request in one way.
            let other_secret = b"another secret, 32 bytes or more";
            let refused = [
                ("no header", vec![]),
                ("sent twice", vec![valid.clone(), valid.clone()]),
                ("another scheme", vec![format!("Basic {}", token_for(1))]),
                ("not a token", vec![bearer("abc")]),
                (
                    "another secret",
                    vec![bearer(&signed_token(other_secret, 1, in_one_hour()))],
                ),
                ("expired", vec![bearer(&signed_token(SECRET, 1, 1))]),
                ("revoked merchant", vec![bearer(&token_for(2))]),
                ("unknown merchant", vec![bearer(&token_for(3))]),
            ];
            for (case, sent) in &refused {
                let sent: Vec<&str> = sent.iter().map(String::as_str).collect();
                let checked = credential.authenticate(&route, &request(&sent)).await;
                assert_eq!(checked.err(), Some(StatusCode::UNAUTHORIZED), "{case}");
            }
        });
    }

    #[test]
    fn the_wrapper_checks_the_routes_action_and_answers_403_when_it_is_denied() {
        actix_web::rt::System::new().block_on(async {
            let credential = BearerToken(web::Data::new(MerchantTokens::new()));
            let read = AuthorizedRoute::new(Method::Get, "/account", Action::ReadAccount);
            let close = AuthorizedRoute::new(Method::Delete, "/account", Action::CloseAccount);
            let valid = bearer(&token_for(1));

            let allowed = credential.authorize(&read, &request(&[&valid])).await;
            assert_eq!(
                allowed.ok().map(|caller| caller.caller().identity().id),
                Some("merchant_a")
            );

            let denied = credential.authorize(&close, &request(&[&valid])).await;
            assert_eq!(denied.err(), Some(StatusCode::FORBIDDEN));

            let no_token = credential.authorize(&close, &request(&[])).await;
            assert_eq!(no_token.err(), Some(StatusCode::UNAUTHORIZED));
        });
    }

    async fn account(caller: VerifiedCaller<Merchant>, _nothing: ()) -> String {
        format!("account of {}", caller.identity().id)
    }

    async fn close_account(
        _caller: AuthorizedCaller<Merchant, Action>,
        _nothing: (),
    ) -> &'static str {
        "closed"
    }

    fn routes(config: &mut web::ServiceConfig) {
        let tokens = web::Data::new(MerchantTokens::new());
        let account_route = AuthenticatedRoute::<MerchantTokens>::new(Method::Get, "/account");
        let close_route = AuthorizedRoute::<MerchantTokens, Action>::new(
            Method::Delete,
            "/account",
            Action::CloseAccount,
        );

        Routes::new()
            .authenticated(account_route, BearerToken(tokens.clone()), account)
            .authorized(close_route, BearerToken(tokens), close_account)
            .register(config);
    }

    #[test]
    fn routes_added_with_a_bearer_token_answer_200_401_and_403() {
        actix_web::rt::System::new().block_on(async {
            let app = test::init_service(App::new().configure(routes)).await;
            let valid = (header::AUTHORIZATION, bearer(&token_for(1)));

            let read = test::TestRequest::get()
                .uri("/account")
                .insert_header(valid.clone())
                .to_request();
            assert_eq!(
                test::call_and_read_body(&app, read).await,
                "account of merchant_a"
            );

            let no_token = test::TestRequest::get().uri("/account").to_request();
            let response = test::call_service(&app, no_token).await;
            assert_eq!(response.status(), StatusCode::UNAUTHORIZED);

            let denied = test::TestRequest::delete()
                .uri("/account")
                .insert_header(valid)
                .to_request();
            let response = test::call_service(&app, denied).await;
            assert_eq!(response.status(), StatusCode::FORBIDDEN);
        });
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
