//! What is true of a stored credential, whatever kind of credential it is.

/// Whether a stored credential may still be used.
///
/// The application's storage reports this for each credential it finds, and
/// the library rejects every credential that is not [`Self::Active`].
///
/// Storage that deletes a credential when it is revoked reports
/// [`Self::Active`] for every credential it still holds.
///
/// More states may be added later, so a `match` on this type outside this
/// crate needs a `_` arm.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum CredentialStatus {
    /// The credential may be used.
    Active,
    /// The credential was withdrawn and must not be accepted.
    Revoked,
}
