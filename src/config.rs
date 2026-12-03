use std::fmt;
use std::str::FromStr;
use std::time::Duration;

use laravel::config::{Config, Env};

/// The signing algorithms a token may use.
///
/// HMAC algorithms sign with `JWT_SECRET`; RSA and ECDSA algorithms sign with `JWT_PRIVATE_KEY` and verify with
/// `JWT_PUBLIC_KEY`. `JWT_ALGO` names one of them, such as `RS256`.
///
/// ```
/// use laravel_jwt::Algorithm;
///
/// assert_eq!("ES256".parse::<Algorithm>(), Ok(Algorithm::ES256));
/// assert!("none".parse::<Algorithm>().is_err());
/// assert!(Algorithm::HS512.is_hmac());
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Algorithm {
    /// HMAC with SHA-256.
    HS256,
    /// HMAC with SHA-384.
    HS384,
    /// HMAC with SHA-512.
    HS512,
    /// RSASSA-PKCS1-v1_5 with SHA-256.
    RS256,
    /// RSASSA-PKCS1-v1_5 with SHA-384.
    RS384,
    /// RSASSA-PKCS1-v1_5 with SHA-512.
    RS512,
    /// ECDSA with the P-256 curve and SHA-256.
    ES256,
    /// ECDSA with the P-384 curve and SHA-384.
    ES384,
}

impl Algorithm {
    /// Whether the algorithm signs with a shared secret rather than a key pair.
    #[must_use]
    pub const fn is_hmac(self) -> bool {
        matches!(self, Self::HS256 | Self::HS384 | Self::HS512)
    }

    pub(crate) const fn to_jsonwebtoken(self) -> jsonwebtoken::Algorithm {
        match self {
            Self::HS256 => jsonwebtoken::Algorithm::HS256,
            Self::HS384 => jsonwebtoken::Algorithm::HS384,
            Self::HS512 => jsonwebtoken::Algorithm::HS512,
            Self::RS256 => jsonwebtoken::Algorithm::RS256,
            Self::RS384 => jsonwebtoken::Algorithm::RS384,
            Self::RS512 => jsonwebtoken::Algorithm::RS512,
            Self::ES256 => jsonwebtoken::Algorithm::ES256,
            Self::ES384 => jsonwebtoken::Algorithm::ES384,
        }
    }
}

impl FromStr for Algorithm {
    type Err = String;

    fn from_str(name: &str) -> Result<Self, Self::Err> {
        match name.to_ascii_uppercase().as_str() {
            "HS256" => Ok(Self::HS256),
            "HS384" => Ok(Self::HS384),
            "HS512" => Ok(Self::HS512),
            "RS256" => Ok(Self::RS256),
            "RS384" => Ok(Self::RS384),
            "RS512" => Ok(Self::RS512),
            "ES256" => Ok(Self::ES256),
            "ES384" => Ok(Self::ES384),
            _ => Err("expected one of HS256, HS384, HS512, RS256, RS384, RS512, ES256 or ES384".to_owned()),
        }
    }
}

/// Where the guard looks for a token, in [`JwtConfig::sources`] order.
///
/// ```
/// use laravel_jwt::TokenSource;
///
/// let only_headers = vec![TokenSource::Header];
/// # assert_eq!(only_headers.len(), 1);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TokenSource {
    /// The `Authorization: Bearer <token>` header.
    Header,
    /// The `token` query string parameter.
    Query,
    /// The `token` cookie.
    Cookie,
}

/// The JWT settings, read from the environment when the application starts.
///
/// | Field | Variable | Default |
/// | --- | --- | --- |
/// | `secret` | `JWT_SECRET` | none |
/// | `algo` | `JWT_ALGO` | `HS256` |
/// | `public_key` | `JWT_PUBLIC_KEY` | none |
/// | `private_key` | `JWT_PRIVATE_KEY` | none |
/// | `ttl` | `JWT_TTL` (minutes, `null` for none) | 60 minutes |
/// | `refresh_ttl` | `JWT_REFRESH_TTL` (minutes) | 2 weeks |
/// | `leeway` | `JWT_LEEWAY` (seconds) | 0 |
/// | `blacklist_enabled` | `JWT_BLACKLIST_ENABLED` | `true` |
/// | `blacklist_grace_period` | `JWT_BLACKLIST_GRACE_PERIOD` (seconds) | 0 |
/// | `issuer` | `JWT_ISSUER` | `APP_URL` |
/// | `audience` | `JWT_AUDIENCE` | none |
/// | `sources` | | header, query, cookie |
///
/// The keys hold PEM text, or a path to a PEM file relative to the application's base path. `Debug` never shows
/// the secret or the private key.
///
/// ```
/// use laravel_jwt::{JwtConfig, TokenSource};
///
/// let config = JwtConfig { secret: Some("s".repeat(32)), ..JwtConfig::default() };
///
/// assert_eq!(config.sources, [TokenSource::Header, TokenSource::Query, TokenSource::Cookie]);
/// assert!(!format!("{config:?}").contains("sss"));
/// ```
#[derive(Clone, PartialEq, Eq)]
pub struct JwtConfig {
    /// The HMAC secret. HMAC algorithms need at least 32 bytes.
    pub secret: Option<String>,
    /// The algorithm every token is signed with. Tokens signed with any other algorithm are rejected.
    pub algo: Algorithm,
    /// The public key, as PEM text or a path, for RSA and ECDSA algorithms.
    pub public_key: Option<String>,
    /// The private key, as PEM text or a path, for RSA and ECDSA algorithms.
    pub private_key: Option<String>,
    /// How long a token is valid. `None` issues tokens without an `exp` claim, which never expire.
    pub ttl: Option<Duration>,
    /// How long after it was first issued a token may still be refreshed.
    pub refresh_ttl: Duration,
    /// Clock skew allowed when checking `exp`, `nbf`, `iat` and the refresh window.
    pub leeway: Duration,
    /// Whether invalidated and refreshed tokens are remembered in the cache and rejected.
    pub blacklist_enabled: bool,
    /// How long a refreshed token keeps working, so requests already in flight can finish.
    pub blacklist_grace_period: Duration,
    /// The `iss` claim tokens are issued with and must carry.
    pub issuer: String,
    /// The `aud` claim tokens are issued with and must carry, if any.
    pub audience: Option<String>,
    /// Where the guard looks for a token, first match wins.
    pub sources: Vec<TokenSource>,
}

impl JwtConfig {
    pub(crate) fn from_env(config: &Config, env: &Env) -> Self {
        let defaults = Self::default();

        Self {
            secret: env.get("JWT_SECRET"),
            algo: env.get("JWT_ALGO").unwrap_or(defaults.algo),
            public_key: env.get("JWT_PUBLIC_KEY"),
            private_key: env.get("JWT_PRIVATE_KEY"),
            ttl: env.get::<Ttl>("JWT_TTL").map_or(defaults.ttl, |ttl| ttl.0),
            refresh_ttl: env.get("JWT_REFRESH_TTL").map_or(defaults.refresh_ttl, minutes),
            leeway: env.get("JWT_LEEWAY").map_or(defaults.leeway, Duration::from_secs),
            blacklist_enabled: env.get("JWT_BLACKLIST_ENABLED").unwrap_or(defaults.blacklist_enabled),
            blacklist_grace_period: env
                .get("JWT_BLACKLIST_GRACE_PERIOD")
                .map_or(defaults.blacklist_grace_period, Duration::from_secs),
            issuer: env.get("JWT_ISSUER").unwrap_or_else(|| config.app.url.to_string()),
            audience: env.get("JWT_AUDIENCE"),
            sources: defaults.sources,
        }
    }
}

const fn minutes(minutes: u64) -> Duration {
    Duration::from_secs(minutes * 60)
}

/// `JWT_TTL`: whole minutes, or `never`. The framework reads `null` as an unset variable...
struct Ttl(Option<Duration>);

impl FromStr for Ttl {
    type Err = String;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        if value.eq_ignore_ascii_case("never") {
            return Ok(Self(None));
        }

        value
            .parse()
            .map(|value| Self(Some(minutes(value))))
            .map_err(|_| "expected a number of minutes or `never`".to_owned())
    }
}

impl Default for JwtConfig {
    fn default() -> Self {
        Self {
            secret: None,
            algo: Algorithm::HS256,
            public_key: None,
            private_key: None,
            ttl: Some(minutes(60)),
            refresh_ttl: minutes(20_160),
            leeway: Duration::ZERO,
            blacklist_enabled: true,
            blacklist_grace_period: Duration::ZERO,
            issuer: "http://localhost".to_owned(),
            audience: None,
            sources: vec![TokenSource::Header, TokenSource::Query, TokenSource::Cookie],
        }
    }
}

impl fmt::Debug for JwtConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("JwtConfig")
            .field("secret", &self.secret.as_ref().map(|_| "[redacted]"))
            .field("algo", &self.algo)
            .field("public_key", &self.public_key)
            .field("private_key", &self.private_key.as_ref().map(|_| "[redacted]"))
            .field("ttl", &self.ttl)
            .field("refresh_ttl", &self.refresh_ttl)
            .field("leeway", &self.leeway)
            .field("blacklist_enabled", &self.blacklist_enabled)
            .field("blacklist_grace_period", &self.blacklist_grace_period)
            .field("issuer", &self.issuer)
            .field("audience", &self.audience)
            .field("sources", &self.sources)
            .finish()
    }
}
