use laravel::cache;
use laravel::time::SignedDuration;

use crate::claims::Claims;
use crate::config::JwtConfig;

/// How long to remember a token that never expires...
const FOREVER: i64 = 100 * 365 * 24 * 60 * 60;

/// Remembers the token until nothing can be done with it anymore. It keeps working until `valid_until`.
pub(crate) async fn add(claims: &Claims, valid_until: i64, now: i64, config: &JwtConfig) -> laravel::Result<()> {
    let ttl = remember_for(claims, now, config);

    cache::put(&key(claims), valid_until, SignedDuration::from_secs(ttl)).await
}

pub(crate) async fn has(claims: &Claims, now: i64) -> laravel::Result<bool> {
    let valid_until: Option<i64> = cache::get(&key(claims)).await?;

    Ok(valid_until.is_some_and(|valid_until| now >= valid_until))
}

fn key(claims: &Claims) -> String {
    format!("jwt:blacklist:{}", claims.jti)
}

fn remember_for(claims: &Claims, now: i64, config: &JwtConfig) -> i64 {
    claims
        .useless_after(config)
        .map_or(FOREVER, |useless_after| useless_after - now)
        .max(1)
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;

    fn claims(exp: Option<i64>) -> Claims {
        Claims {
            sub: "1".to_owned(),
            iat: 1_000,
            nbf: 1_000,
            exp,
            jti: "abc".to_owned(),
            iss: "http://localhost".to_owned(),
            aud: None,
            prv: "p".to_owned(),
            custom: serde_json::Map::new(),
        }
    }

    fn config() -> JwtConfig {
        JwtConfig {
            refresh_ttl: Duration::from_secs(600),
            ..JwtConfig::default()
        }
    }

    #[test]
    fn entries_are_keyed_by_the_token_id() {
        assert_eq!(key(&claims(None)), "jwt:blacklist:abc");
    }

    #[test]
    fn entries_live_as_long_as_the_token_can_still_be_used() {
        assert_eq!(remember_for(&claims(Some(5_000)), 1_100, &config()), 3_900);
        assert_eq!(remember_for(&claims(Some(1_060)), 1_100, &config()), 500);
        assert_eq!(remember_for(&claims(Some(1_060)), 1_600, &config()), 1);
        assert_eq!(remember_for(&claims(Some(1_060)), 9_999, &config()), 1);
        assert_eq!(remember_for(&claims(None), 1_100, &config()), 3_153_600_000);
    }
}
