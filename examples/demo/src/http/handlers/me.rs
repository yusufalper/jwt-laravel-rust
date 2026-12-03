use laravel::prelude::*;

use crate::models::User;

pub async fn show(Authenticated(user): Authenticated<User>) -> Json<User> {
    Json(user)
}
