use std::fmt;
use std::path::Path;

use jsonwebtoken::{DecodingKey, EncodingKey, Header, Validation};
use laravel::http::Request;
use serde::Serialize;

use crate::blacklist;
use crate::claims::Claims;
use crate::config::{Algorithm, JwtConfig, TokenSource};
use crate::error::JwtError;
use crate::subject::JwtSubject;

const MIN_SECRET_BYTES: usize = 32;

/// An encoded token. It serializes as the token itself, for responses, but `Debug` never shows it.
///
/// ```
/// use laravel_jwt::Token;
///
/// let token = Token::from("header.payload.signature");
///
/// assert_eq!(token.as_str(), "header.payload.signature");
/// assert_eq!(format!("{token:?}"), "Token([redacted])");
/// assert_eq!(serde_json::to_string(&token)?, r#""header.payload.signature""#);
/// # Ok::<(), serde_json::Error>(())
/// ```
#[derive(Clone, PartialEq, Eq, Serialize)]
#[serde(transparent)]
pub struct Token(String);

impl Token {
    /// The encoded token.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl From<&str> for Token {
    fn from(token: &str) -> Self {
        Self(token.to_owned())
    }
}

impl fmt::Debug for Token {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Token([redacted])")
    }
}

/// Issues, verifies, refreshes and invalidates tokens. [`JwtExt::with_jwt`](crate::JwtExt::with_jwt) registers
/// it as a service, so handlers take it as `Inject<Jwt>`:
///
/// ```no_run
/// use laravel::prelude::*;
/// use laravel_jwt::Jwt;
/// # use laravel::auth::Authenticatable;
/// # use laravel::hash::PasswordHash;
/// # #[derive(Clone)] pub struct User { id: u64 }
/// # impl Authenticatable for User {
/// #     type Id = u64;
/// #     fn auth_id(&self) -> u64 { self.id }
/// #     fn auth_password(&self) -> Option<&PasswordHash> { None }
/// #     fn remember_token(&self) -> Option<&str> { None }
/// # }
/// # impl laravel_jwt::JwtSubject for User {}
///
/// pub async fn store(jwt: Inject<Jwt>, request: Request) -> laravel::Result<Json<serde_json::Value>> {
///     let user = User { id: 1 };
///     let token = jwt.issue(&user).await?;
///     let claims = jwt.parse(token.as_str()).await?;
///
///     let token = jwt.refresh(jwt.token(&request)?.as_str()).await?;
///
///     Ok(Json(serde_json::json!({ "access_token": token, "sub": claims.sub })))
/// }
/// ```
pub struct Jwt {
    config: JwtConfig,
    encoding: EncodingKey,
    decoding: DecodingKey,
}

impl Jwt {
    /// Builds the signing and verification keys from the configuration. Key paths are relative to `base_path`.
    ///
    /// # Errors
    ///
    /// Fails with [`JwtError::Config`] when the secret is missing or shorter than 32 bytes, or a key is missing or
    /// isn't valid PEM for the algorithm.
    pub(crate) fn new(config: JwtConfig, base_path: &Path) -> Result<Self, JwtError> {
        let (encoding, decoding) = if config.algo.is_hmac() {
            hmac_keys(config.secret.as_deref())?
        } else {
            let private = pem(config.private_key.as_deref(), "JWT_PRIVATE_KEY", base_path)?;
            let public = pem(config.public_key.as_deref(), "JWT_PUBLIC_KEY", base_path)?;
            pair_keys(config.algo, &private, &public)?
        };

        Ok(Self {
            config,
            encoding,
            decoding,
        })
    }

    /// Issues a token for `user`.
    ///
    /// # Errors
    ///
    /// Fails when the token can't be signed.
    pub async fn issue<U: JwtSubject>(&self, user: &U) -> laravel::Result<Token> {
        self.encode(&Claims::issue(user, jti()?, now(), &self.config))
    }

    /// Verifies a token: its signature and algorithm, issuer, audience, `nbf`, `iat` and `exp`, and that it isn't
    /// blacklisted.
    ///
    /// # Errors
    ///
    /// Fails with a [`JwtError`] that responds with `401` when the token is refused, or with the cache's error.
    pub async fn parse(&self, token: &str) -> laravel::Result<Claims> {
        let claims = self.decode(token)?;
        claims.validate(now(), &self.config)?;
        self.ensure_not_blacklisted(&claims).await?;

        Ok(claims)
    }

    /// Exchanges a token for a new one with the same subject and claims, even after it expired, as long as its
    /// refresh window is open. The old token is blacklisted, but keeps working for the grace period.
    ///
    /// # Errors
    ///
    /// Fails with a [`JwtError`] that responds with `401` when the token is refused, or with the cache's error.
    pub async fn refresh(&self, token: &str) -> laravel::Result<Token> {
        let claims = self.decode(token)?;
        let now = now();
        claims.validate_refreshable(now, &self.config)?;
        self.ensure_not_blacklisted(&claims).await?;

        let refreshed = self.encode(&claims.refreshed(jti()?, now, &self.config))?;

        if self.config.blacklist_enabled {
            let grace = i64::try_from(self.config.blacklist_grace_period.as_secs()).unwrap_or(i64::MAX / 2);
            blacklist::add(&claims, now + grace, now, &self.config).await?;
        }

        Ok(refreshed)
    }

    /// Blacklists a token at once, such as when its user logs out. A token whose refresh window is open can be
    /// invalidated after it expired.
    ///
    /// # Errors
    ///
    /// Fails with a [`JwtError`] that responds with `401` when the token is refused, with
    /// [`JwtError::Config`] when the blacklist is disabled, or with the cache's error.
    pub async fn invalidate(&self, token: &str) -> laravel::Result<()> {
        if !self.config.blacklist_enabled {
            return Err(JwtError::Config("Enable `JWT_BLACKLIST_ENABLED` to invalidate tokens.".to_owned()).into());
        }

        let claims = self.decode(token)?;
        let now = now();
        claims.validate_refreshable(now, &self.config)?;
        self.ensure_not_blacklisted(&claims).await?;

        blacklist::add(&claims, now, now, &self.config).await
    }

    /// The request's token, from the first of the configured [`sources`](JwtConfig::sources) that has one.
    ///
    /// # Errors
    ///
    /// Fails with [`JwtError::Missing`], which responds with `401`, when no source has a token.
    pub fn token(&self, request: &Request) -> Result<Token, JwtError> {
        self.config
            .sources
            .iter()
            .find_map(|source| match source {
                TokenSource::Header => request.bearer_token().map(Token::from),
                TokenSource::Query => query_token(request),
                TokenSource::Cookie => request.cookie("token").filter(|token| !token.is_empty()).map(Token),
            })
            .ok_or(JwtError::Missing)
    }

    fn encode(&self, claims: &Claims) -> laravel::Result<Token> {
        let header = Header::new(self.config.algo.to_jsonwebtoken());

        jsonwebtoken::encode(&header, claims, &self.encoding)
            .map(Token)
            .map_err(|_| JwtError::Config("The token couldn't be signed.".to_owned()).into())
    }

    fn decode(&self, token: &str) -> Result<Claims, JwtError> {
        let mut validation = Validation::new(self.config.algo.to_jsonwebtoken());
        validation.required_spec_claims.clear();
        validation.validate_exp = false;
        validation.validate_nbf = false;
        validation.validate_aud = false;

        jsonwebtoken::decode::<Claims>(token, &self.decoding, &validation)
            .map(|data| data.claims)
            .map_err(|_| JwtError::Invalid)
    }

    async fn ensure_not_blacklisted(&self, claims: &Claims) -> laravel::Result<()> {
        if self.config.blacklist_enabled && blacklist::has(claims, now()).await? {
            return Err(JwtError::Blacklisted.into());
        }

        Ok(())
    }
}

impl fmt::Debug for Jwt {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Jwt")
            .field("config", &self.config)
            .finish_non_exhaustive()
    }
}

fn hmac_keys(secret: Option<&str>) -> Result<(EncodingKey, DecodingKey), JwtError> {
    let Some(secret) = secret else {
        return Err(JwtError::Config(
            "`JWT_SECRET` isn't set: run `laravel jwt:secret`.".to_owned(),
        ));
    };
    if secret.len() < MIN_SECRET_BYTES {
        return Err(JwtError::Config(format!(
            "`JWT_SECRET` must be at least {MIN_SECRET_BYTES} bytes long: run `laravel jwt:secret --force`."
        )));
    }

    let invalid = |_| JwtError::Config("`JWT_SECRET` can't be used as an HMAC key.".to_owned());

    Ok((
        EncodingKey::from_secret(secret.as_bytes()).map_err(invalid)?,
        DecodingKey::from_secret(secret.as_bytes()).map_err(invalid)?,
    ))
}

fn pem(value: Option<&str>, variable: &str, base_path: &Path) -> Result<Vec<u8>, JwtError> {
    let Some(value) = value else {
        return Err(JwtError::Config(format!("`{variable}` isn't set.")));
    };
    if value.trim_start().starts_with("-----BEGIN") {
        return Ok(value.as_bytes().to_vec());
    }

    std::fs::read(base_path.join(value))
        .map_err(|_| JwtError::Config(format!("`{variable}` names a file that can't be read.")))
}

fn pair_keys(algo: Algorithm, private: &[u8], public: &[u8]) -> Result<(EncodingKey, DecodingKey), JwtError> {
    let invalid = |variable: &str| JwtError::Config(format!("`{variable}` isn't a valid PEM key for {algo:?}."));

    let keys = if matches!(algo, Algorithm::ES256 | Algorithm::ES384) {
        (EncodingKey::from_ec_pem(private), DecodingKey::from_ec_pem(public))
    } else {
        (EncodingKey::from_rsa_pem(private), DecodingKey::from_rsa_pem(public))
    };

    Ok((
        keys.0.map_err(|_| invalid("JWT_PRIVATE_KEY"))?,
        keys.1.map_err(|_| invalid("JWT_PUBLIC_KEY"))?,
    ))
}

fn query_token(request: &Request) -> Option<Token> {
    form_urlencoded::parse(request.uri().query()?.as_bytes())
        .find(|(name, value)| name == "token" && !value.is_empty())
        .map(|(_, value)| Token(value.into_owned()))
}

fn jti() -> laravel::Result<String> {
    Ok(hex(&random::<16>()?))
}

pub(crate) fn random<const N: usize>() -> laravel::Result<[u8; N]> {
    let mut bytes = [0; N];
    getrandom::fill(&mut bytes).map_err(|_| JwtError::Config("The system's random source failed.".to_owned()))?;

    Ok(bytes)
}

pub(crate) fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn now() -> i64 {
    laravel::now().timestamp().as_second()
}
