use laravel::hash::{self, Password};
use laravel::prelude::*;
use laravel::validation::invalid;
use laravel_jwt::{Jwt, JwtConfig, Token};
use serde_json::{Value, json};

use crate::models::User;

#[laravel::input]
#[validate(anyone)]
pub struct Login {
    #[transform(lowercase)]
    #[validate(required, email)]
    email: String,
    #[validate(required)]
    password: Password,
}

pub async fn store(jwt: Inject<Jwt>, Valid(login): Valid<Login>) -> laravel::Result<Json<Value>> {
    let user = User::first_where(User::email.eq(&login.email)).await?;
    let Some(user) = user else {
        invalid!(email => "These credentials do not match our records.");
    };
    if !hash::check(&login.password, &user.password).await {
        invalid!(email => "These credentials do not match our records.");
    }

    Ok(Json(token_response(&jwt.issue(&user).await?)))
}

pub async fn destroy(jwt: Inject<Jwt>, request: Request) -> laravel::Result<StatusCode> {
    jwt.invalidate(jwt.token(&request)?.as_str()).await?;

    Ok(StatusCode::NO_CONTENT)
}

pub fn token_response(token: &Token) -> Value {
    let ttl = laravel::config().section::<JwtConfig>().ttl;

    json!({
        "access_token": token,
        "token_type": "bearer",
        "expires_in": ttl.map(|ttl| ttl.as_secs()),
    })
}
