//! Checking that a verified caller may perform an action.
//!
//! The application says what its identities are allowed to do by implementing
//! [`CallerPermissions`]. [`authorize_action`] asks that question and, when
//! the answer is yes, returns an [`AuthorizedCaller`].
//!
//! Code outside this crate can read an [`AuthorizedCaller`] but cannot create
//! one. This compiles:
//!
//! ```
//! use secure_api::action::AuthorizedCaller;
//!
//! struct User;
//! struct ReadReports;
//!
//! fn run_report(_proof: &AuthorizedCaller<User, ReadReports>) {}
//! ```
//!
//! Filling in the fields directly does not:
//!
//! ```compile_fail
//! use secure_api::action::AuthorizedCaller;
//! use secure_api::caller::VerifiedCaller;
//!
//! struct User;
//! struct ReadReports;
//!
//! fn skip_the_check(caller: VerifiedCaller<User>) -> AuthorizedCaller<User, ReadReports> {
//!     AuthorizedCaller { caller, action: ReadReports }
//! }
//! ```

use std::fmt;

use crate::caller::VerifiedCaller;

/// Says which actions an identity may perform.
///
/// The application implements this on its identity type.
pub trait CallerPermissions {
    /// The application's list of actions, usually an enum.
    type Action;

    /// Returns `true` only if this identity may perform `action`.
    fn permits(&self, action: &Self::Action) -> bool;
}

/// A verified caller that has been allowed to perform one action.
///
/// Holding an `AuthorizedCaller<I, A>` proves that the caller's credential
/// was verified and that the identity permits the action returned by
/// [`Self::action`].
#[derive(Debug)]
pub struct AuthorizedCaller<I, A> {
    caller: VerifiedCaller<I>,
    action: A,
}

impl<I, A> AuthorizedCaller<I, A> {
    /// The verified caller.
    pub fn caller(&self) -> &VerifiedCaller<I> {
        &self.caller
    }

    /// The action the caller was allowed to perform.
    pub fn action(&self) -> &A {
        &self.action
    }
}

/// The caller's identity does not permit the requested action.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActionDenied;

impl fmt::Display for ActionDenied {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "the caller is not allowed to perform this action")
    }
}

impl std::error::Error for ActionDenied {}

/// Checks that `caller` may perform `action`.
///
/// This is the only way to obtain an [`AuthorizedCaller`].
pub fn authorize_action<I>(
    caller: VerifiedCaller<I>,
    action: I::Action,
) -> Result<AuthorizedCaller<I, I::Action>, ActionDenied>
where
    I: CallerPermissions,
{
    if caller.identity().permits(&action) {
        Ok(AuthorizedCaller { caller, action })
    } else {
        Err(ActionDenied)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Debug, Clone, PartialEq)]
    enum Action {
        ReadPayment,
        RefundPayment,
    }

    /// An identity that may perform only the actions it lists, like a
    /// dashboard user whose role grants certain permissions.
    #[derive(Debug)]
    struct DashboardUser {
        granted: Vec<Action>,
    }

    impl CallerPermissions for DashboardUser {
        type Action = Action;

        fn permits(&self, action: &Action) -> bool {
            self.granted.contains(action)
        }
    }

    /// An identity that may perform every action, like a merchant's own
    /// server-side API key.
    #[derive(Debug)]
    struct MerchantKey;

    impl CallerPermissions for MerchantKey {
        type Action = Action;

        fn permits(&self, _action: &Action) -> bool {
            true
        }
    }

    #[test]
    fn allows_an_action_the_identity_permits() {
        let caller = VerifiedCaller::new(DashboardUser {
            granted: vec![Action::ReadPayment],
        });

        let authorized = authorize_action(caller, Action::ReadPayment).unwrap();

        assert_eq!(authorized.action(), &Action::ReadPayment);
        assert_eq!(
            authorized.caller().identity().granted,
            vec![Action::ReadPayment]
        );
    }

    #[test]
    fn denies_an_action_the_identity_does_not_permit() {
        let caller = VerifiedCaller::new(DashboardUser {
            granted: vec![Action::ReadPayment],
        });

        let denied = authorize_action(caller, Action::RefundPayment).unwrap_err();

        assert_eq!(denied, ActionDenied);
    }

    #[test]
    fn denies_everything_to_an_identity_with_no_grants() {
        let caller = VerifiedCaller::new(DashboardUser { granted: vec![] });

        assert!(authorize_action(caller, Action::ReadPayment).is_err());
    }

    #[test]
    fn an_identity_can_permit_every_action() {
        let caller = VerifiedCaller::new(MerchantKey);

        assert!(authorize_action(caller, Action::RefundPayment).is_ok());
    }
}
