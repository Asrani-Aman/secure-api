//! The identity of a caller whose credential has been verified.
//!
//! Code outside this crate can read a [`VerifiedCaller`] but cannot create
//! one. This compiles:
//!
//! ```
//! use secure_api::caller::VerifiedCaller;
//! use secure_api::ids::MerchantId;
//!
//! fn merchant_of(caller: &VerifiedCaller) -> &MerchantId {
//!     caller.merchant_id()
//! }
//! ```
//!
//! Calling the constructor from outside does not:
//!
//! ```compile_fail
//! use secure_api::caller::{ProfileScope, VerifiedCaller};
//! use secure_api::ids::MerchantId;
//!
//! let merchant_id = MerchantId::parse("merchant_a").unwrap();
//! let forged = VerifiedCaller::new(merchant_id, ProfileScope::AllProfiles);
//! ```
//!
//! Neither does filling in the fields directly:
//!
//! ```compile_fail
//! use secure_api::caller::{ProfileScope, VerifiedCaller};
//! use secure_api::ids::MerchantId;
//!
//! let merchant_id = MerchantId::parse("merchant_a").unwrap();
//! let profile_scope = ProfileScope::AllProfiles;
//! let forged = VerifiedCaller { merchant_id, profile_scope };
//! ```

use crate::ids::{MerchantId, ProfileId};

/// Which of a merchant's profiles a caller may act on.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProfileScope {
    /// Every profile of the merchant.
    AllProfiles,
    /// Only the named profile.
    Only(ProfileId),
}

/// A caller whose credential this crate has verified.
///
/// Holding this value proves that verification succeeded, that the credential
/// belongs to the merchant returned by [`Self::merchant_id`], and that the
/// caller is limited to the profiles returned by [`Self::profile_scope`].
#[derive(Debug)]
pub struct VerifiedCaller {
    merchant_id: MerchantId,
    profile_scope: ProfileScope,
}

impl VerifiedCaller {
    /// Records a successful verification. Only this crate's verification code
    /// may call this.
    #[cfg_attr(
        not(test),
        expect(dead_code, reason = "called once API-key verification is added")
    )]
    pub(crate) fn new(merchant_id: MerchantId, profile_scope: ProfileScope) -> Self {
        Self {
            merchant_id,
            profile_scope,
        }
    }

    /// The merchant the verified credential belongs to.
    pub fn merchant_id(&self) -> &MerchantId {
        &self.merchant_id
    }

    /// The profiles of that merchant the caller may act on.
    pub fn profile_scope(&self) -> &ProfileScope {
        &self.profile_scope
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reports_the_merchant_and_scope_it_was_created_with() {
        let merchant_id = MerchantId::parse("merchant_a").unwrap();
        let profile_id = ProfileId::parse("pro_1").unwrap();

        let merchant_wide = VerifiedCaller::new(merchant_id.clone(), ProfileScope::AllProfiles);
        assert_eq!(merchant_wide.merchant_id(), &merchant_id);
        assert_eq!(merchant_wide.profile_scope(), &ProfileScope::AllProfiles);

        let one_profile =
            VerifiedCaller::new(merchant_id.clone(), ProfileScope::Only(profile_id.clone()));
        assert_eq!(one_profile.merchant_id(), &merchant_id);
        assert_eq!(one_profile.profile_scope(), &ProfileScope::Only(profile_id));
    }
}
