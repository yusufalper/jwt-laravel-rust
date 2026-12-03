use laravel::errors::Status;

/// Why a token was refused, or why the JWT settings can't be used.
///
/// Token problems respond with `401`; their messages never include the token. Configuration problems respond with
/// `500` and stop the application from booting.
///
/// ```
/// use laravel_jwt::JwtError;
///
/// assert_eq!(JwtError::Expired.to_string(), "The token has expired.");
/// ```
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error, Status)]
pub enum JwtError {
    /// The request carries no token.
    #[error("A token is required.")]
    #[status(401)]
    Missing,
    /// The token is malformed, its signature doesn't match, it uses another algorithm, or its issuer or audience
    /// is wrong.
    #[error("The token is invalid.")]
    #[status(401)]
    Invalid,
    /// The token's `exp` has passed.
    #[error("The token has expired.")]
    #[status(401)]
    Expired,
    /// The token's `nbf` or `iat` is in the future.
    #[error("The token is not valid yet.")]
    #[status(401)]
    NotYetValid,
    /// The token was invalidated or refreshed.
    #[error("The token has been blacklisted.")]
    #[status(401)]
    Blacklisted,
    /// The token's refresh window has closed.
    #[error("The token can no longer be refreshed.")]
    #[status(401)]
    RefreshExpired,
    /// The JWT settings can't sign or verify tokens.
    #[error("{0}")]
    Config(String),
}
