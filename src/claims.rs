use std::any::type_name;

use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};

use crate::config::JwtConfig;
use crate::error::JwtError;
use crate::subject::JwtSubject;

const REGISTERED: [&str; 8] = ["sub", "iat", "nbf", "exp", "jti", "iss", "aud", "prv"];

/// The claims of a verified token, as [`Jwt::parse`](crate::Jwt::parse) returns them. Times are Unix seconds.
///
/// ```
/// use laravel_jwt::Claims;
/// use serde_json::json;
///
/// let claims: Claims = serde_json::from_value(json!({
///     "sub": "7", "iat": 10, "nbf": 10, "exp": 70, "jti": "a", "iss": "http://localhost", "prv": "p", "admin": true,
/// }))?;
///
/// assert_eq!(claims.sub, "7");
/// assert_eq!(claims.custom["admin"], true);
/// # Ok::<(), serde_json::Error>(())
/// ```
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Claims {
    /// The subject: the user's [`jwt_identifier`](JwtSubject::jwt_identifier).
    pub sub: String,
    /// When the token's refresh chain began. Refreshing keeps it, so the refresh window can't be extended.
    pub iat: i64,
    /// When the token starts being valid.
    pub nbf: i64,
    /// When the token stops being valid, or `None` when the TTL is disabled.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exp: Option<i64>,
    /// The token's unique ID, which the blacklist remembers.
    pub jti: String,
    /// The issuer.
    pub iss: String,
    /// The audience, when one is configured.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub aud: Option<String>,
    /// A hash of the user type the token was issued for, so another user type's token is refused.
    pub prv: String,
    /// The subject's [custom claims](JwtSubject::jwt_custom_claims).
    #[serde(flatten)]
    pub custom: Map<String, Value>,
}

impl Claims {
    pub(crate) fn issue<U: JwtSubject>(user: &U, jti: String, now: i64, config: &JwtConfig) -> Self {
        let mut custom = user.jwt_custom_claims();
        custom.retain(|name, _| !REGISTERED.contains(&name.as_str()));

        Self {
            sub: user.jwt_identifier(),
            iat: now,
            nbf: now,
            exp: config.ttl.map(|ttl| now + seconds(ttl)),
            jti,
            iss: config.issuer.clone(),
            aud: config.audience.clone(),
            prv: provider_hash::<U>(),
            custom,
        }
    }

    pub(crate) fn refreshed(&self, jti: String, now: i64, config: &JwtConfig) -> Self {
        Self {
            nbf: now,
            exp: config.ttl.map(|ttl| now + seconds(ttl)),
            jti,
            ..self.clone()
        }
    }

    /// Checks everything but the signature, which decoding already checked.
    pub(crate) fn validate(&self, now: i64, config: &JwtConfig) -> Result<(), JwtError> {
        self.validate_origin(now, config)?;

        if self.exp.is_some_and(|exp| now >= exp + seconds(config.leeway)) {
            return Err(JwtError::Expired);
        }

        Ok(())
    }

    /// Checks a token that is being refreshed or invalidated, which may already have expired.
    pub(crate) fn validate_refreshable(&self, now: i64, config: &JwtConfig) -> Result<(), JwtError> {
        self.validate_origin(now, config)?;

        if now >= self.refresh_until(config) {
            return Err(JwtError::RefreshExpired);
        }

        Ok(())
    }

    /// The moment after which nothing can be done with the token, so the blacklist can forget it.
    pub(crate) fn useless_after(&self, config: &JwtConfig) -> Option<i64> {
        let expiry = self.exp? + seconds(config.leeway);

        Some(expiry.max(self.refresh_until(config)))
    }

    pub(crate) fn is_for<U: JwtSubject>(&self) -> bool {
        self.prv == provider_hash::<U>()
    }

    /// The `sub` claim as the user's ID: numbers parse from their digits, strings are taken as they are.
    pub(crate) fn subject_id<Id: DeserializeOwned>(&self) -> Option<Id> {
        serde_json::from_str(&self.sub)
            .ok()
            .or_else(|| serde_json::from_value(Value::String(self.sub.clone())).ok())
    }

    fn validate_origin(&self, now: i64, config: &JwtConfig) -> Result<(), JwtError> {
        if self.iss != config.issuer || self.aud != config.audience {
            return Err(JwtError::Invalid);
        }

        let latest = now + seconds(config.leeway);
        if self.nbf > latest || self.iat > latest {
            return Err(JwtError::NotYetValid);
        }

        Ok(())
    }

    fn refresh_until(&self, config: &JwtConfig) -> i64 {
        self.iat + seconds(config.refresh_ttl) + seconds(config.leeway)
    }
}

fn provider_hash<U>() -> String {
    Sha256::digest(type_name::<U>())
        .iter()
        .take(20)
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

fn seconds(duration: std::time::Duration) -> i64 {
    i64::try_from(duration.as_secs()).unwrap_or(i64::MAX / 2)
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use laravel::auth::Authenticatable;
    use laravel::hash::PasswordHash;
    use proptest::prelude::*;
    use serde_json::json;

    use super::*;

    #[derive(Clone)]
    struct User(u64);

    impl Authenticatable for User {
        type Id = u64;

        fn auth_id(&self) -> u64 {
            self.0
        }

        fn auth_password(&self) -> Option<&PasswordHash> {
            None
        }

        fn remember_token(&self) -> Option<&str> {
            None
        }
    }

    impl JwtSubject for User {
        fn jwt_custom_claims(&self) -> Map<String, Value> {
            Map::from_iter([("role".to_owned(), json!("admin")), ("exp".to_owned(), json!(1))])
        }
    }

    #[derive(Clone)]
    struct Admin;

    impl Authenticatable for Admin {
        type Id = String;

        fn auth_id(&self) -> String {
            "root".to_owned()
        }

        fn auth_password(&self) -> Option<&PasswordHash> {
            None
        }

        fn remember_token(&self) -> Option<&str> {
            None
        }
    }

    impl JwtSubject for Admin {}

    fn config() -> JwtConfig {
        JwtConfig {
            ttl: Some(Duration::from_secs(60)),
            refresh_ttl: Duration::from_secs(600),
            leeway: Duration::from_secs(5),
            issuer: "https://app.test".to_owned(),
            ..JwtConfig::default()
        }
    }

    fn claims() -> Claims {
        Claims::issue(&User(7), "jti".to_owned(), 1_000, &config())
    }

    #[test]
    fn issuing_fills_the_registered_claims_and_drops_custom_ones_that_collide() {
        let claims = claims();

        assert_eq!(claims.sub, "7");
        assert_eq!((claims.iat, claims.nbf, claims.exp), (1_000, 1_000, Some(1_060)));
        assert_eq!(claims.jti, "jti");
        assert_eq!(claims.iss, "https://app.test");
        assert_eq!(claims.aud, None);
        assert_eq!(claims.custom, Map::from_iter([("role".to_owned(), json!("admin"))]));
        assert_eq!(claims.prv.len(), 40);
    }

    #[test]
    fn a_disabled_ttl_issues_no_expiry() {
        let config = JwtConfig { ttl: None, ..config() };

        let claims = Claims::issue(&User(7), "jti".to_owned(), 1_000, &config);

        assert_eq!(claims.exp, None);
        assert_eq!(claims.validate(i64::MAX / 4, &config), Ok(()));
        assert_eq!(claims.useless_after(&config), None);
    }

    #[test]
    fn expiry_is_checked_with_the_leeway_at_its_exact_boundary() {
        let claims = claims();

        assert_eq!(claims.validate(1_064, &config()), Ok(()));
        assert_eq!(claims.validate(1_065, &config()), Err(JwtError::Expired));
    }

    #[test]
    fn tokens_from_the_future_are_refused_beyond_the_leeway() {
        let claims = claims();

        assert_eq!(claims.validate(995, &config()), Ok(()));
        assert_eq!(claims.validate(994, &config()), Err(JwtError::NotYetValid));

        let early = Claims {
            iat: 900,
            nbf: 1_000,
            ..claims.clone()
        };
        assert_eq!(early.validate(994, &config()), Err(JwtError::NotYetValid));
        assert_eq!(early.validate(995, &config()), Ok(()));

        let issued_later = Claims {
            iat: 1_000,
            nbf: 900,
            ..claims
        };
        assert_eq!(issued_later.validate(994, &config()), Err(JwtError::NotYetValid));
    }

    #[test]
    fn the_issuer_and_audience_must_match() {
        let claims = claims();

        let other_issuer = Claims {
            iss: "https://evil.test".to_owned(),
            ..claims.clone()
        };
        assert_eq!(other_issuer.validate(1_000, &config()), Err(JwtError::Invalid));

        let unexpected_audience = Claims {
            aud: Some("mobile".to_owned()),
            ..claims.clone()
        };
        assert_eq!(unexpected_audience.validate(1_000, &config()), Err(JwtError::Invalid));

        let mobile = JwtConfig {
            audience: Some("mobile".to_owned()),
            ..config()
        };
        assert_eq!(unexpected_audience.validate(1_000, &mobile), Ok(()));
        assert_eq!(claims.validate(1_000, &mobile), Err(JwtError::Invalid));
    }

    #[test]
    fn the_refresh_window_starts_at_the_first_issue_and_includes_the_leeway() {
        let claims = claims();

        assert_eq!(claims.validate_refreshable(1_604, &config()), Ok(()));
        assert_eq!(
            claims.validate_refreshable(1_605, &config()),
            Err(JwtError::RefreshExpired)
        );

        let refreshed = claims.refreshed("next".to_owned(), 1_500, &config());
        assert_eq!(
            (refreshed.iat, refreshed.nbf, refreshed.exp),
            (1_000, 1_500, Some(1_560))
        );
        assert_eq!(refreshed.jti, "next");
        assert_eq!(
            refreshed.validate_refreshable(1_605, &config()),
            Err(JwtError::RefreshExpired)
        );
    }

    #[test]
    fn refreshing_checks_the_origin_too() {
        let other_issuer = Claims {
            iss: "https://evil.test".to_owned(),
            ..claims()
        };

        assert_eq!(
            other_issuer.validate_refreshable(1_000, &config()),
            Err(JwtError::Invalid)
        );
    }

    #[test]
    fn a_token_is_useless_after_its_expiry_or_refresh_window_whichever_is_later() {
        let claims = claims();
        assert_eq!(claims.useless_after(&config()), Some(1_605));

        let long_lived = JwtConfig {
            ttl: Some(Duration::from_secs(6_000)),
            ..config()
        };
        let claims = Claims::issue(&User(7), "jti".to_owned(), 1_000, &long_lived);
        assert_eq!(claims.useless_after(&long_lived), Some(7_005));
    }

    #[test]
    fn the_provider_hash_tells_user_types_apart() {
        let claims = claims();

        assert!(claims.is_for::<User>());
        assert!(!claims.is_for::<Admin>());
        assert_ne!(provider_hash::<User>(), provider_hash::<Admin>());
    }

    #[test]
    fn subjects_read_back_as_numeric_or_string_ids() {
        let admin = Claims::issue(&Admin, "jti".to_owned(), 1_000, &config());
        assert_eq!(admin.sub, "root");
        assert_eq!(admin.subject_id::<String>(), Some("root".to_owned()));

        assert_eq!(claims().subject_id::<u64>(), Some(7));
        assert_eq!(admin.subject_id::<u64>(), None);

        let numeric_string = Claims {
            sub: "42".to_owned(),
            ..admin
        };
        assert_eq!(numeric_string.subject_id::<String>(), Some("42".to_owned()));
    }

    #[test]
    fn huge_durations_saturate_instead_of_overflowing() {
        assert_eq!(seconds(Duration::from_secs(u64::MAX)), i64::MAX / 2);
        assert_eq!(seconds(Duration::from_secs(90)), 90);
    }

    fn custom_claims() -> impl Strategy<Value = Map<String, Value>> {
        let value = prop_oneof![
            any::<bool>().prop_map(Value::from),
            any::<i64>().prop_map(Value::from),
            ".*".prop_map(Value::from),
        ];

        prop::collection::btree_map("[a-z_]{1,12}", value, 0..8).prop_map(|claims| {
            claims
                .into_iter()
                .filter(|(name, _)| !REGISTERED.contains(&name.as_str()))
                .collect()
        })
    }

    proptest! {
        #[test]
        fn claims_round_trip_through_json(custom in custom_claims(), now in 0..i64::MAX / 4, sub in ".*") {
            let claims = Claims { sub, custom, ..Claims::issue(&User(1), "jti".to_owned(), now, &config()) };

            let json = serde_json::to_string(&claims).unwrap();

            prop_assert_eq!(serde_json::from_str::<Claims>(&json).unwrap(), claims);
        }
    }
}
