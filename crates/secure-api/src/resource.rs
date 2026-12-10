//! Loading a resource only when it is within the caller's scope.
//!
//! The application describes one kind of resource by implementing
//! [`ResourceStore`]: how to find it for an identity, and how to tell whether
//! a found resource belongs to that identity. [`load_resource`] runs both and
//! requires an [`AuthorizedCaller`], so a resource cannot be loaded through
//! this module before the credential and action checks have passed.

use std::fmt;
use std::future::Future;

use crate::action::AuthorizedCaller;

/// Finds one kind of resource in the application's storage.
pub trait ResourceStore {
    /// The application's identity type.
    type Identity;

    /// What identifies one resource, such as a payment ID.
    type Id;

    /// The resource itself, such as a payment.
    type Resource;

    /// What the storage reports when a lookup cannot be completed.
    type Error;

    /// Finds the resource named `id` among those `identity` may access.
    ///
    /// The lookup itself must be limited to the identity's scope, for example
    /// by filtering on the merchant in the database query. Returns `Ok(None)`
    /// when there is no such resource in that scope.
    fn find(
        &self,
        identity: &Self::Identity,
        id: &Self::Id,
    ) -> impl Future<Output = Result<Option<Self::Resource>, Self::Error>> + Send;

    /// Returns `true` only if `resource` belongs to `identity`'s scope.
    ///
    /// [`load_resource`] runs this on whatever [`Self::find`] returns, so a
    /// lookup that forgets to filter does not hand out another caller's data.
    fn is_in_scope(&self, identity: &Self::Identity, resource: &Self::Resource) -> bool;
}

/// Why a resource was not handed to the caller.
///
/// `E` is the storage's error type. Tell the caller of the API "not found"
/// for both [`Self::NotFound`] and [`Self::OutOfScope`], so the response does
/// not reveal that a resource exists in someone else's scope.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ResourceAccessError<E> {
    /// The scoped lookup found nothing.
    NotFound,
    /// The lookup returned a resource outside the caller's scope. This means
    /// the lookup is not filtering correctly and should be treated as a bug.
    OutOfScope,
    /// The storage lookup failed.
    Store(E),
}

impl<E: fmt::Display> fmt::Display for ResourceAccessError<E> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotFound => write!(f, "resource not found"),
            Self::OutOfScope => write!(f, "lookup returned a resource outside the caller's scope"),
            Self::Store(error) => write!(f, "resource lookup failed: {error}"),
        }
    }
}

impl<E: fmt::Debug + fmt::Display> std::error::Error for ResourceAccessError<E> {}

/// Loads the resource named `id` if it is within the authorized caller's
/// scope.
pub async fn load_resource<S, A>(
    authorized: &AuthorizedCaller<S::Identity, A>,
    id: &S::Id,
    store: &S,
) -> Result<S::Resource, ResourceAccessError<S::Error>>
where
    S: ResourceStore,
{
    let identity = authorized.caller().identity();

    let resource = store
        .find(identity, id)
        .await
        .map_err(ResourceAccessError::Store)?
        .ok_or(ResourceAccessError::NotFound)?;

    if store.is_in_scope(identity, &resource) {
        Ok(resource)
    } else {
        Err(ResourceAccessError::OutOfScope)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::action::{authorize_action, CallerPermissions};
    use crate::caller::VerifiedCaller;
    use crate::test_support::run_ready;

    /// Identifier types an application would define itself.
    #[derive(Debug, Clone, PartialEq)]
    struct MerchantId(String);

    #[derive(Debug, Clone, PartialEq)]
    struct PaymentId(String);

    struct Merchant {
        merchant_id: MerchantId,
    }

    struct ReadPayment;

    impl CallerPermissions for Merchant {
        type Action = ReadPayment;

        fn permits(&self, _action: &ReadPayment) -> bool {
            true
        }
    }

    #[derive(Debug, Clone, PartialEq)]
    struct Payment {
        payment_id: PaymentId,
        merchant_id: MerchantId,
    }

    /// How a stand-in store behaves when asked for a payment.
    enum Lookup {
        /// Filters by merchant, as a correct query does.
        Scoped,
        /// Forgets the merchant filter.
        Unscoped,
        /// Fails every time.
        Broken,
    }

    /// Stand-in storage holding `pay_7`, which belongs to `merchant_a`.
    struct PaymentStore {
        lookup: Lookup,
    }

    impl ResourceStore for PaymentStore {
        type Identity = Merchant;
        type Id = PaymentId;
        type Resource = Payment;
        type Error = String;

        async fn find(
            &self,
            identity: &Merchant,
            id: &PaymentId,
        ) -> Result<Option<Payment>, String> {
            let stored = Payment {
                payment_id: PaymentId("pay_7".to_owned()),
                merchant_id: MerchantId("merchant_a".to_owned()),
            };
            let id_matches = &stored.payment_id == id;
            let merchant_matches = stored.merchant_id == identity.merchant_id;

            match self.lookup {
                Lookup::Scoped => Ok((id_matches && merchant_matches).then_some(stored)),
                Lookup::Unscoped => Ok(id_matches.then_some(stored)),
                Lookup::Broken => Err("database unreachable".to_owned()),
            }
        }

        fn is_in_scope(&self, identity: &Merchant, resource: &Payment) -> bool {
            resource.merchant_id == identity.merchant_id
        }
    }

    fn authorized(merchant: &str) -> AuthorizedCaller<Merchant, ReadPayment> {
        let caller = VerifiedCaller::new(Merchant {
            merchant_id: MerchantId(merchant.to_owned()),
        });
        authorize_action(caller, ReadPayment).expect("the stand-in identity permits everything")
    }

    fn load(
        merchant: &str,
        payment: &str,
        lookup: Lookup,
    ) -> Result<Payment, ResourceAccessError<String>> {
        let payment_id = PaymentId(payment.to_owned());
        run_ready(load_resource(
            &authorized(merchant),
            &payment_id,
            &PaymentStore { lookup },
        ))
    }

    #[test]
    fn the_owner_gets_its_own_payment() {
        let payment = load("merchant_a", "pay_7", Lookup::Scoped).unwrap();

        assert_eq!(payment.payment_id.0, "pay_7");
    }

    #[test]
    fn another_merchant_is_told_the_payment_is_not_found() {
        let error = load("merchant_b", "pay_7", Lookup::Scoped).unwrap_err();

        assert_eq!(error, ResourceAccessError::NotFound);
    }

    #[test]
    fn a_payment_that_does_not_exist_is_not_found() {
        let error = load("merchant_a", "pay_8", Lookup::Scoped).unwrap_err();

        assert_eq!(error, ResourceAccessError::NotFound);
    }

    #[test]
    fn a_lookup_that_forgets_to_filter_is_caught() {
        let error = load("merchant_b", "pay_7", Lookup::Unscoped).unwrap_err();

        assert_eq!(error, ResourceAccessError::OutOfScope);
    }

    #[test]
    fn a_lookup_that_forgets_to_filter_still_serves_the_owner() {
        assert!(load("merchant_a", "pay_7", Lookup::Unscoped).is_ok());
    }

    #[test]
    fn a_failed_lookup_is_reported_as_a_storage_error() {
        let error = load("merchant_a", "pay_7", Lookup::Broken).unwrap_err();

        assert_eq!(
            error,
            ResourceAccessError::Store("database unreachable".to_owned())
        );
    }
}
