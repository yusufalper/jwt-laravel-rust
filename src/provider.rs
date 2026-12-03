use std::marker::PhantomData;

use laravel::auth::UserProvider;
use laravel::config::{Config, Env};
use laravel::container::{Container, Registrar};
use laravel::foundation::{ApplicationBuilder, ServiceProvider};

use crate::command::JwtSecret;
use crate::config::JwtConfig;
use crate::guard::JwtGuard;
use crate::subject::JwtSubject;
use crate::token::Jwt;

/// Adds JWT authentication to an application in one call.
///
/// `P` is the [`UserProvider`] the guard finds users with, the same one the session guard takes, such as
/// `model::Users<User>`:
///
/// ```no_run
/// use laravel::{Application, model};
/// use laravel_jwt::JwtExt;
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
/// Application::configure().with_jwt::<model::Users<User>>();
/// ```
pub trait JwtExt: Sized {
    /// Registers the [`Jwt`] service, the [`JwtGuard<P>`] and the `jwt:secret` command, with the settings the
    /// `JWT_*` variables give. Booting fails when they can't sign tokens, except while `JWT_SECRET` isn't set, so
    /// that `jwt:secret` can still run.
    #[must_use]
    fn with_jwt<P>(self) -> Self
    where
        P: UserProvider,
        P::User: JwtSubject;

    /// Like [`with_jwt`](JwtExt::with_jwt), then adjusts the settings. The `JWT_*` variables still apply to every
    /// field you don't change. Use it instead of `with_jwt`, not as well.
    ///
    /// ```no_run
    /// # use laravel::{Application, model};
    /// use laravel_jwt::{JwtExt, TokenSource};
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
    /// Application::configure().with_jwt_config::<model::Users<User>>(|jwt| {
    ///     jwt.sources = vec![TokenSource::Header];
    /// });
    /// ```
    #[must_use]
    fn with_jwt_config<P>(self, configure: impl FnOnce(&mut JwtConfig) + 'static) -> Self
    where
        P: UserProvider,
        P::User: JwtSubject;
}

impl JwtExt for ApplicationBuilder {
    fn with_jwt<P>(self) -> Self
    where
        P: UserProvider,
        P::User: JwtSubject,
    {
        self.with_jwt_config::<P>(|_| {})
    }

    fn with_jwt_config<P>(self, configure: impl FnOnce(&mut JwtConfig) + 'static) -> Self
    where
        P: UserProvider,
        P::User: JwtSubject,
    {
        self.with_providers(|providers| {
            providers.add(JwtServiceProvider::<P>(PhantomData));
        })
        .with_config(move |config, _| configure(config.section_mut::<JwtConfig>()))
    }
}

struct JwtServiceProvider<P>(PhantomData<fn() -> P>);

impl<P> ServiceProvider for JwtServiceProvider<P>
where
    P: UserProvider,
    P::User: JwtSubject,
{
    fn config(&self, config: &mut Config, env: &Env) {
        let jwt = JwtConfig::from_env(config, env);

        config.set(jwt);
    }

    fn register(&self, app: &mut Registrar) {
        app.commands().add::<JwtSecret>();

        app.singleton(async |app| {
            let config = app.config().section::<JwtConfig>().clone();

            Ok(Jwt::new(config, &app.config().app.base_path)?)
        });

        app.singleton(async |app| {
            let jwt = app.resolve::<Jwt>().await?;
            let users = P::__resolve(app.clone()).await?;

            Ok(JwtGuard::<P>::new(jwt, users))
        });
    }

    async fn boot(&self, app: &Container) -> laravel::Result<()> {
        let config = app.config().section::<JwtConfig>();
        if config.algo.is_hmac() && config.secret.is_none() {
            return Ok(());
        }

        app.resolve::<Jwt>().await.map(drop)
    }
}
