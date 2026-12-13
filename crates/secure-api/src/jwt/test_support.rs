//! Stand-ins shared by the unit tests of `jwt`.

use std::collections::BTreeMap;

use jsonwebtoken::{get_current_timestamp, Algorithm, EncodingKey, Header};

use super::{JwtAuthProfile, JwtCallerRecord, JwtCallerStore, JwtVerificationKey, UnverifiedJwt};
use crate::action::CallerPermissions;
use crate::credential::CredentialStatus;

pub(super) const SECRET: &[u8] = b"0123456789abcdef0123456789abcdef";

/// Claims for these tests: every value is a number, so no claims struct is
/// needed.
pub(super) type Claims = BTreeMap<String, u64>;

pub(super) fn claims(entries: &[(&str, u64)]) -> Claims {
    entries
        .iter()
        .map(|(name, value)| (name.to_string(), *value))
        .collect()
}

pub(super) fn sign(algorithm: Algorithm, secret: &[u8], claims: &Claims) -> UnverifiedJwt {
    let key = EncodingKey::from_secret(secret).unwrap();
    let text = jsonwebtoken::encode(&Header::new(algorithm), claims, &key).unwrap();
    UnverifiedJwt::parse(&text).unwrap()
}

pub(super) fn in_one_hour() -> u64 {
    get_current_timestamp() + 3600
}

/// A token for `user` that passes the check against `SECRET`.
pub(super) fn token_for(user: u64) -> UnverifiedJwt {
    sign(
        Algorithm::HS256,
        SECRET,
        &claims(&[("exp", in_one_hour()), ("user", user)]),
    )
}

#[derive(Debug, Clone, PartialEq)]
pub(super) enum Action {
    ReadPayment,
    RefundPayment,
}

/// A user who may read payments but not refund them.
#[derive(Debug, PartialEq)]
pub(super) struct ReadOnlyUser {
    pub(super) name: String,
}

impl CallerPermissions for ReadOnlyUser {
    type Action = Action;

    fn permits(&self, action: &Action) -> bool {
        *action == Action::ReadPayment
    }
}

/// Stand-in storage: user 7 is active, user 8 is revoked, and there is no
/// other user.
pub(super) struct TwoUserStore;

impl JwtCallerStore for TwoUserStore {
    type Claims = Claims;
    type Identity = ReadOnlyUser;
    type Error = String;

    async fn find(&self, claims: Claims) -> Result<Option<JwtCallerRecord<ReadOnlyUser>>, String> {
        let status = match claims.get("user").copied() {
            Some(7) => CredentialStatus::Active,
            Some(8) => CredentialStatus::Revoked,
            _ => return Ok(None),
        };
        Ok(Some(JwtCallerRecord {
            identity: ReadOnlyUser {
                name: format!("user_{}", claims["user"]),
            },
            status,
        }))
    }
}

/// The profile an application would write for its users, built from
/// `SECRET` and the stand-in storage above.
pub(super) struct UserTokens {
    key: JwtVerificationKey,
    users: TwoUserStore,
}

impl UserTokens {
    pub(super) fn new() -> Self {
        Self {
            key: JwtVerificationKey::hs256(SECRET).unwrap(),
            users: TwoUserStore,
        }
    }
}

impl JwtAuthProfile for UserTokens {
    type Identity = ReadOnlyUser;
    type Store = TwoUserStore;

    const NAME: &'static str = "user";

    fn verification_key(&self) -> &JwtVerificationKey {
        &self.key
    }

    fn store(&self) -> &TwoUserStore {
        &self.users
    }
}
