//! The identity of a caller whose credential has been verified.
//!
//! Each application defines its own identity type, because applications
//! disagree about what a caller is: a merchant, a user, a service. This crate
//! wraps that identity in [`VerifiedCaller`] once verification succeeds.
//!
//! Code outside this crate can read a [`VerifiedCaller`] but cannot create
//! one. This compiles:
//!
//! ```
//! use secure_api::caller::VerifiedCaller;
//!
//! struct Merchant {
//!     name: String,
//! }
//!
//! fn merchant_name(caller: &VerifiedCaller<Merchant>) -> &str {
//!     &caller.identity().name
//! }
//! ```
//!
//! Calling the constructor from outside does not:
//!
//! ```compile_fail
//! use secure_api::caller::VerifiedCaller;
//!
//! struct Merchant {
//!     name: String,
//! }
//!
//! let identity = Merchant { name: "merchant_a".to_owned() };
//! let forged = VerifiedCaller::new(identity);
//! ```
//!
//! Neither does filling in the field directly:
//!
//! ```compile_fail
//! use secure_api::caller::VerifiedCaller;
//!
//! struct Merchant {
//!     name: String,
//! }
//!
//! let identity = Merchant { name: "merchant_a".to_owned() };
//! let forged = VerifiedCaller { identity };
//! ```

/// A caller whose credential this crate has verified.
///
/// `I` is the application's identity type. Holding a `VerifiedCaller<I>`
/// proves that verification succeeded and that the credential belongs to the
/// identity returned by [`Self::identity`].
#[derive(Debug)]
pub struct VerifiedCaller<I> {
    identity: I,
}

impl<I> VerifiedCaller<I> {
    /// Records a successful verification. Only this crate's verification code
    /// may call this.
    pub(crate) fn new(identity: I) -> Self {
        Self { identity }
    }

    /// The identity the verified credential belongs to.
    pub fn identity(&self) -> &I {
        &self.identity
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Identifier types an application would define itself.
    #[derive(Debug, Clone, PartialEq)]
    struct MerchantId(String);

    #[derive(Debug, Clone, PartialEq)]
    struct ProfileId(String);

    /// What a payments application might use: a merchant, limited to some of
    /// its profiles.
    #[derive(Debug, PartialEq)]
    struct MerchantCaller {
        merchant_id: MerchantId,
        profile_scope: ProfileScope,
    }

    #[derive(Debug, PartialEq)]
    enum ProfileScope {
        AllProfiles,
        Only(ProfileId),
    }

    /// What a different application might use: a signed-in user.
    #[derive(Debug, PartialEq)]
    struct UserCaller {
        user_name: String,
        is_admin: bool,
    }

    #[test]
    fn holds_a_merchant_shaped_identity() {
        let merchant_id = MerchantId("merchant_a".to_owned());
        let profile_id = ProfileId("pro_1".to_owned());

        let merchant_wide = VerifiedCaller::new(MerchantCaller {
            merchant_id: merchant_id.clone(),
            profile_scope: ProfileScope::AllProfiles,
        });
        assert_eq!(merchant_wide.identity().merchant_id, merchant_id);
        assert_eq!(
            merchant_wide.identity().profile_scope,
            ProfileScope::AllProfiles
        );

        let one_profile = VerifiedCaller::new(MerchantCaller {
            merchant_id: merchant_id.clone(),
            profile_scope: ProfileScope::Only(profile_id.clone()),
        });
        assert_eq!(
            one_profile.identity().profile_scope,
            ProfileScope::Only(profile_id)
        );
    }

    #[test]
    fn holds_a_user_shaped_identity() {
        let caller = VerifiedCaller::new(UserCaller {
            user_name: "asha".to_owned(),
            is_admin: false,
        });

        assert_eq!(
            caller.identity(),
            &UserCaller {
                user_name: "asha".to_owned(),
                is_admin: false,
            }
        );
    }
}
