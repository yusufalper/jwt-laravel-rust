//! JWT authentication for [Laravel for Rust](https://github.com/laravel/rust), a port of `tymon/jwt-auth`.
//!
//! Register the package with [`JwtExt::with_jwt`], protect routes with
//! `Authenticate::via::<JwtGuard<model::Users<User>>>()`, and issue, refresh and invalidate tokens with the
//! [`Jwt`] service. Handlers behind the guard extract `Authenticated<User>` as usual.
//!
//! ```no_run
//! use laravel::auth::{Authenticate, Authenticated};
//! use laravel::prelude::*;
//! use laravel::{Application, model};
//! use laravel_jwt::{Jwt, JwtExt, JwtGuard, JwtSubject};
//! # use laravel::auth::{Authenticatable, RememberToken};
//! # use laravel::hash::PasswordHash;
//! # #[model::model]
//! # #[derive(Authenticatable)]
//! # pub struct User {
//! #     pub id: u64,
//! #     pub email: String,
//! #     #[serde(skip)]
//! #     pub password: PasswordHash,
//! #     #[serde(skip)]
//! #     pub remember_token: Option<RememberToken>,
//! # }
//!
//! impl JwtSubject for User {}
//!
//! async fn me(Authenticated(user): Authenticated<User>) -> Json<User> {
//!     Json(user)
//! }
//!
//! async fn logout(jwt: Inject<Jwt>, request: Request) -> laravel::Result<()> {
//!     jwt.invalidate(jwt.token(&request)?.as_str()).await
//! }
//!
//! Application::configure()
//!     .with_jwt::<model::Users<User>>()
//!     .with_routing(|routing, _| {
//!         routing.api(|route| {
//!             route.middleware(Authenticate::via::<JwtGuard<model::Users<User>>>()).group(|route| {
//!                 route.get("/me", me);
//!                 route.delete("/session", logout);
//!             });
//!         });
//!     });
//! ```
#![deny(missing_docs)]
#![forbid(unsafe_code)]

mod blacklist;
mod claims;
mod command;
mod config;
mod error;
mod guard;
mod provider;
mod subject;
mod token;

pub use claims::Claims;
pub use config::{Algorithm, JwtConfig, TokenSource};
pub use error::JwtError;
pub use guard::JwtGuard;
pub use provider::JwtExt;
pub use subject::JwtSubject;
pub use token::{Jwt, Token};
