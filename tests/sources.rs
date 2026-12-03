mod support;

use laravel::testing::prelude::*;
use laravel_jwt::{JwtExt, TokenSource};
use support::{User, Users, token_for};

#[laravel::test(app = support::create)]
async fn the_token_is_read_from_the_bearer_header(app: Application) {
    let token = token_for(&app, 1).await;

    app.get("/api/me").token(token.as_str()).await.assert_ok();
    app.get("/api/me")
        .header("authorization", format!("bearer {}", token.as_str()))
        .await
        .assert_ok();
    app.get("/api/me")
        .header("authorization", format!("Basic {}", token.as_str()))
        .await
        .assert_unauthorized();
}

#[laravel::test(app = support::create)]
async fn the_token_is_read_from_the_query_string(app: Application) {
    let token = token_for(&app, 1).await;

    app.get(format!("/api/me?page=2&token={}", token.as_str()))
        .await
        .assert_ok();
    app.get("/api/me?token=").await.assert_unauthorized();
    app.get(format!("/api/me?other={}", token.as_str()))
        .await
        .assert_unauthorized();
}

#[laravel::test(app = support::create)]
async fn the_token_is_read_from_the_cookie(app: Application) {
    let token = token_for(&app, 1).await;

    app.get("/api/me").cookie("token", token.as_str()).await.assert_ok();
    app.get("/api/me").cookie("token", "").await.assert_unauthorized();
    app.get("/api/me")
        .cookie("other", token.as_str())
        .await
        .assert_unauthorized();
}

#[laravel::test(app = support::create)]
async fn the_header_comes_before_the_query_string_and_the_cookie(app: Application) {
    let token = token_for(&app, 1).await;

    app.get("/api/me?token=invalid").token(token.as_str()).await.assert_ok();
    app.get(format!("/api/me?token={}", token.as_str()))
        .token("invalid")
        .await
        .assert_unauthorized();
    app.get("/api/me")
        .token("invalid")
        .cookie("token", token.as_str())
        .await
        .assert_unauthorized();
}

#[laravel::test(app = support::create)]
async fn the_query_string_comes_before_the_cookie(app: Application) {
    let token = token_for(&app, 1).await;

    app.get(format!("/api/me?token={}", token.as_str()))
        .cookie("token", "invalid")
        .await
        .assert_ok();
    app.get("/api/me?token=invalid")
        .cookie("token", token.as_str())
        .await
        .assert_unauthorized();
}

fn cookie_first_app() -> Application {
    support::base()
        .with_jwt_config::<Users<User>>(|jwt| jwt.sources = vec![TokenSource::Cookie, TokenSource::Query])
        .create()
}

#[laravel::test(app = cookie_first_app)]
async fn the_sources_and_their_order_are_configurable(app: Application) {
    let token = token_for(&app, 1).await;

    app.get("/api/me")
        .cookie("token", token.as_str())
        .token("invalid")
        .await
        .assert_ok();
    app.get("/api/me?token=invalid")
        .cookie("token", token.as_str())
        .await
        .assert_ok();
    app.get(format!("/api/me?token={}", token.as_str()))
        .cookie("token", "invalid")
        .await
        .assert_unauthorized();
    app.get("/api/me").token(token.as_str()).await.assert_unauthorized();
}
