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
