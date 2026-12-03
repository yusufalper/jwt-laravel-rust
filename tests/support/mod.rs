#![allow(dead_code, reason = "each test crate uses a different part of the support module")]

use std::marker::PhantomData;
use std::sync::Mutex;

use laravel::auth::{Authenticatable, Authenticate, Authenticated, UserProvider};
use laravel::foundation::ApplicationBuilder;
use laravel::hash::PasswordHash;
use laravel::testing::prelude::*;
use laravel_jwt::{Jwt, JwtExt, JwtGuard, JwtSubject, Token};
use serde_json::{Map, Value};

pub const SECRET: &str = "test-secret-that-is-long-enough-for-hs256-0123456789";

#[derive(Debug, Clone, PartialEq)]
pub struct User {
    pub id: u64,
    pub email: String,
    pub claims: Map<String, Value>,
}

impl User {
    pub fn new(id: u64) -> Self {
        Self {
            id,
            email: format!("user{id}@example.com"),
            claims: Map::new(),
        }
    }
}

impl Authenticatable for User {
    type Id = u64;

    fn auth_id(&self) -> u64 {
        self.id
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
        self.claims.clone()
    }
}

#[derive(Debug, Clone)]
pub struct Admin {
    pub id: u64,
}

impl Authenticatable for Admin {
    type Id = u64;

    fn auth_id(&self) -> u64 {
        self.id
    }

    fn auth_password(&self) -> Option<&PasswordHash> {
        None
    }

    fn remember_token(&self) -> Option<&str> {
        None
    }
}

impl JwtSubject for Admin {}

/// An in-memory user store, so the tests need no database.
pub struct Users<U>(Mutex<Vec<User>>, PhantomData<fn() -> U>);

impl Users<User> {
    pub fn with(users: impl IntoIterator<Item = User>) -> Self {
        Self(Mutex::new(users.into_iter().collect()), PhantomData)
    }

    pub fn delete(&self, id: u64) {
        self.0.lock().unwrap().retain(|user| user.id != id);
    }
}

impl UserProvider for Users<User> {
    type User = User;

    async fn find(&self, id: &u64) -> laravel::Result<Option<User>> {
        Ok(self.0.lock().unwrap().iter().find(|user| user.id == *id).cloned())
    }

    async fn find_for_login(&self, email: &str) -> laravel::Result<Option<User>> {
        Ok(self.0.lock().unwrap().iter().find(|user| user.email == email).cloned())
    }

    async fn update_password(&self, _: &User, _: &PasswordHash) -> laravel::Result<()> {
        Ok(())
    }

    async fn update_remember_token(&self, _: &User, _: &str) -> laravel::Result<()> {
        Ok(())
    }
}

pub type Guard = JwtGuard<Users<User>>;

pub fn configure() -> ApplicationBuilder {
    base().with_jwt::<Users<User>>()
}

/// The test application without JWT, for tests that register it themselves.
pub fn base() -> ApplicationBuilder {
    Application::configure()
        .for_testing(env!("CARGO_MANIFEST_DIR"))
        .with_envs([("JWT_SECRET", SECRET), ("APP_URL", "http://localhost")])
        .with_services(|app| {
            app.instance(Users::with([User::new(1), User::new(2)]));
        })
        .with_routing(|routing, _| {
            routing.api(|route| {
                route.middleware(Authenticate::via::<Guard>()).group(|route| {
                    route.get("/me", me);
                });
            });
        })
}

pub fn create() -> Application {
    configure().create()
}

async fn me(Authenticated(user): Authenticated<User>) -> Json<Value> {
    Json(serde_json::json!({ "id": user.id, "email": user.email }))
}

pub async fn jwt(app: &Application) -> Inject<Jwt> {
    app.resolve::<Jwt>().await
}

pub async fn token_for(app: &Application, id: u64) -> Token {
    jwt(app).await.issue(&User::new(id)).await.expect("a token is issued")
}

pub fn fixture(name: &str) -> String {
    std::fs::read_to_string(format!("{}/tests/fixtures/{name}", env!("CARGO_MANIFEST_DIR"))).unwrap()
}
