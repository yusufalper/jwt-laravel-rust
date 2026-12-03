use std::fmt;
use std::sync::Arc;

use laravel::auth::{Authenticatable, RequestGuard, UserProvider};
use laravel::http::Request;

use crate::error::JwtError;
use crate::subject::JwtSubject;
use crate::token::Jwt;

/// The request guard that authenticates a request by its token, for the users that provider `P` finds.
///
/// [`JwtExt::with_jwt`](crate::JwtExt::with_jwt) registers it. Protect routes with
/// [`Authenticate::via`](laravel::auth::Authenticate::via), and handlers behind them extract
/// `Authenticated<User>`. A missing, invalid, expired or blacklisted token, a token issued for another user type, and
/// a token whose user no longer exists all get the framework's `401`.
///
/// ```no_run
/// use laravel::auth::{Authenticate, Authenticated};
/// use laravel::model;
/// use laravel::prelude::*;
/// use laravel_jwt::JwtGuard;
/// # use laravel::auth::{Authenticatable, RememberToken};
/// # use laravel::hash::PasswordHash;
/// # #[model::model]
/// # #[derive(Authenticatable)]
/// # pub struct User {
/// #     pub id: u64,
/// #     pub email: String,
/// #     #[serde(skip)]
/// #     pub password: PasswordHash,
/// #     #[serde(skip)]
/// #     pub remember_token: Option<RememberToken>,
/// # }
/// # impl laravel_jwt::JwtSubject for User {}
///
/// pub fn routes(route: &mut Router) {
///     route.middleware(Authenticate::via::<JwtGuard<model::Users<User>>>()).group(|route| {
///         route.get("/me", async |Authenticated(user): Authenticated<User>| Json(user));
///     });
/// }
/// ```
pub struct JwtGuard<P> {
    jwt: Arc<Jwt>,
    users: Arc<P>,
}

impl<P> JwtGuard<P> {
    pub(crate) const fn new(jwt: Arc<Jwt>, users: Arc<P>) -> Self {
        Self { jwt, users }
    }
}

impl<P: UserProvider> RequestGuard for JwtGuard<P>
where
    P::User: JwtSubject,
{
    type User = P::User;

    async fn user(&self, request: &Request) -> laravel::Result<Option<P::User>> {
        let Ok(token) = self.jwt.token(request) else {
            return Ok(None);
        };

        let claims = match self.jwt.parse(token.as_str()).await {
            Ok(claims) => claims,
            Err(error) if error.downcast_ref::<JwtError>().is_some() => {
                tracing::debug!(reason = %error, "refused a JWT");
                return Ok(None);
            }
            Err(error) => return Err(error),
        };

        if !claims.is_for::<P::User>() {
            tracing::debug!("refused a JWT issued for another user type");
            return Ok(None);
        }
        let Some(id) = claims.subject_id::<<P::User as Authenticatable>::Id>() else {
            return Ok(None);
        };

        self.users.find(&id).await
    }
}

impl<P> fmt::Debug for JwtGuard<P> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("JwtGuard")
            .field("jwt", &self.jwt)
            .finish_non_exhaustive()
    }
}
