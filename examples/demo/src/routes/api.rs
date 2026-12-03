use laravel::auth::Authenticate;
use laravel::model;
use laravel::prelude::*;
use laravel_jwt::JwtGuard;
use serde_json::json;

use crate::http::handlers::{me, sessions, token_refreshes};
use crate::models::User;

pub fn routes(route: &mut Router) {
    route.get("/version", async || Json(json!({ "laravel": laravel::VERSION })));

    route.post("/auth/login", sessions::store);
    route.post("/auth/refresh", token_refreshes::store);

    route
        .middleware(Authenticate::via::<JwtGuard<model::Users<User>>>())
        .group(|route| {
            route.post("/auth/logout", sessions::destroy);
            route.get("/me", me::show);
        });

    route.fallback(async || laravel::abort(404));
}
