//! What the application's storage must provide so a token can be verified.

use std::future::Future;

use serde::de::DeserializeOwned;

use crate::credential::CredentialStatus;

/// What the application's storage holds about the caller a token names.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JwtCallerRecord<I> {
    /// The identity the token belongs to.
    pub identity: I,
    /// Whether the caller may still use its tokens. An application that
    /// never withdraws a token before it expires writes
    /// [`CredentialStatus::Active`] here.
    pub status: CredentialStatus,
}

/// Finds the caller that a token's claims name.
///
/// A signature shows who issued a token and that nobody changed it. It
/// cannot show what happened after the token was issued: the user was
/// removed, signed out, or lost a role. The application implements this
/// trait over its database or cache to answer that.
///
/// It receives claims only from a token that passed the signature and
/// expiry check.
///
/// # Example
///
/// A service whose tokens name a user. The users are kept in a map here; a
/// real service would ask its database.
///
/// ```
/// use std::collections::HashMap;
/// use std::convert::Infallible;
///
/// use secure_api::caller::VerifiedCaller;
/// use secure_api::credential::CredentialStatus;
/// use secure_api::jwt::{
///     verify_jwt, JwtCallerRecord, JwtCallerStore, JwtVerificationError, JwtVerificationKey,
///     UnverifiedJwt,
/// };
/// use serde::Deserialize;
///
/// // What this service's tokens carry. The expiry time needs no field
/// // here: it is checked before the claims reach the storage.
/// #[derive(Deserialize)]
/// struct Claims {
///     user_id: String,
/// }
///
/// struct User {
///     id: String,
/// }
///
/// // Every user this service knows, and whether the user may still use
/// // tokens.
/// struct Users {
///     statuses: HashMap<String, CredentialStatus>,
/// }
///
/// impl JwtCallerStore for Users {
///     type Claims = Claims;
///     type Identity = User;
///     // A lookup in a map cannot fail.
///     type Error = Infallible;
///
///     async fn find(&self, claims: Claims) -> Result<Option<JwtCallerRecord<User>>, Infallible> {
///         let Some(status) = self.statuses.get(&claims.user_id) else {
///             return Ok(None);
///         };
///         Ok(Some(JwtCallerRecord {
///             identity: User { id: claims.user_id },
///             status: *status,
///         }))
///     }
/// }
///
/// async fn caller_of(
///     token: &UnverifiedJwt,
///     key: &JwtVerificationKey,
///     users: &Users,
/// ) -> Result<VerifiedCaller<User>, JwtVerificationError<Infallible>> {
///     verify_jwt(token, key, users).await
/// }
/// ```
pub trait JwtCallerStore {
    /// The claims this service's tokens carry. A token whose payload cannot
    /// be read as this type is rejected.
    type Claims: DeserializeOwned;

    /// The application's identity type: who a token belongs to.
    type Identity;

    /// What the storage reports when a lookup cannot be completed.
    type Error;

    /// Finds the caller that `claims` name.
    ///
    /// Returns `Ok(None)` when the storage knows no such caller, and `Err`
    /// only when the lookup itself failed, for example because the database
    /// is unreachable. A caller whose tokens were withdrawn is returned like
    /// any other: the record says so, and
    /// [`verify_jwt`](super::verify_jwt) rejects it. An implementation can
    /// write this as an `async fn`.
    fn find(
        &self,
        claims: Self::Claims,
    ) -> impl Future<Output = Result<Option<JwtCallerRecord<Self::Identity>>, Self::Error>> + Send;
}
