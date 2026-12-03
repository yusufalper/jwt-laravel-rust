use laravel::prelude::*;
use laravel_jwt::Jwt;
use serde_json::Value;

use crate::http::handlers::sessions::token_response;

pub async fn store(jwt: Inject<Jwt>, request: Request) -> laravel::Result<Json<Value>> {
    let token = jwt.refresh(jwt.token(&request)?.as_str()).await?;

    Ok(Json(token_response(&token)))
}
