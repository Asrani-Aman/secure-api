//! One kind of caller that authenticates with a signed token.

use super::{JwtCallerStore, JwtVerificationKey};

/// Describes one kind of caller that authenticates with a signed token:
/// which key its tokens are checked with, where its callers are looked up,
/// and what identity a verified token gives.
///
/// The application implements this once per kind of caller, on a struct that
/// owns the key and the store. A service whose users and whose partner
/// services present tokens signed with different keys has two
/// implementations.
///
/// The trait only describes. It has no method that decides whether a token
/// is valid, so an implementation cannot skip or replace the check: that
/// stays in [`verify_jwt`](super::verify_jwt).
///
/// The storage must return the identity the profile declares. A profile for
/// users whose storage returns administrators does not compile; the test is
/// in `src/jwt/compile_fail_tests.rs`.
///
/// # Example
///
/// A profile for dashboard users, one route that any signed-in user may
/// call, and one route that also needs an action. The storage is written as
/// in the example at [`JwtCallerStore`].
///
/// ```
/// use std::convert::Infallible;
///
/// use secure_api::action::{AuthorizedCaller, CallerPermissions};
/// use secure_api::caller::VerifiedCaller;
/// use secure_api::jwt::{
///     authenticate_jwt_request, authorize_jwt_request, JwtAuthProfile, JwtAuthenticationError,
///     JwtAuthorizationError, JwtCallerRecord, JwtCallerStore, JwtVerificationKey,
/// };
/// use secure_api::route::{AuthenticatedRoute, AuthorizedRoute, Method};
/// use serde::Deserialize;
///
/// #[derive(Clone)]
/// enum Action {
///     ListRefunds,
/// }
///
/// struct User;
///
/// impl CallerPermissions for User {
///     type Action = Action;
///
///     fn permits(&self, _action: &Action) -> bool {
///         true
///     }
/// }
///
/// #[derive(Deserialize)]
/// struct Claims {
///     user_id: String,
/// }
///
/// struct Users;
///
/// impl JwtCallerStore for Users {
///     type Claims = Claims;
///     type Identity = User;
///     type Error = Infallible;
///
///     async fn find(&self, _claims: Claims) -> Result<Option<JwtCallerRecord<User>>, Infallible> {
///         unimplemented!("left out of this example")
///     }
/// }
///
/// // Built once when the service starts. It owns the key and the storage.
/// struct UserTokens {
///     key: JwtVerificationKey,
///     users: Users,
/// }
///
/// impl JwtAuthProfile for UserTokens {
///     type Identity = User;
///     type Store = Users;
///
///     const NAME: &'static str = "dashboard user";
///
///     fn verification_key(&self) -> &JwtVerificationKey {
///         &self.key
///     }
///
///     fn store(&self) -> &Users {
///         &self.users
///     }
/// }
///
/// // Any signed-in user may read their own profile.
/// fn own_profile_route() -> AuthenticatedRoute<UserTokens> {
///     AuthenticatedRoute::new(Method::Get, "/user")
/// }
///
/// // Listing refunds is an action the user must be allowed to perform.
/// fn list_refunds_route() -> AuthorizedRoute<UserTokens, Action> {
///     AuthorizedRoute::new(Method::Get, "/refunds", Action::ListRefunds)
/// }
///
/// async fn check_own_profile(
///     tokens: &UserTokens,
///     presented_token: Option<&str>,
/// ) -> Result<VerifiedCaller<User>, JwtAuthenticationError<Infallible>> {
///     authenticate_jwt_request(&own_profile_route(), tokens, presented_token).await
/// }
///
/// async fn check_list_refunds(
///     tokens: &UserTokens,
///     presented_token: Option<&str>,
/// ) -> Result<AuthorizedCaller<User, Action>, JwtAuthorizationError<Infallible>> {
///     authorize_jwt_request(&list_refunds_route(), tokens, presented_token).await
/// }
/// ```
pub trait JwtAuthProfile {
    /// Who a verified token belongs to.
    type Identity;

    /// Where this kind of caller is looked up. Its identity type must be
    /// this profile's [`Identity`](Self::Identity).
    type Store: JwtCallerStore<Identity = Self::Identity>;

    /// A short name for this kind of caller, for logs and route listings.
    const NAME: &'static str;

    /// The key this kind of caller's tokens are checked with.
    fn verification_key(&self) -> &JwtVerificationKey;

    /// The storage to look the token's caller up in.
    fn store(&self) -> &Self::Store;
}
