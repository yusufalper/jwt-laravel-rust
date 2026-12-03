use app::models::User;
use laravel::model::create;
use laravel::testing::prelude::*;

async fn log_in(app: &Application, user: &User) -> String {
    app.post("/api/auth/login")
        .json(json!({ "email": user.email, "password": "password" }))
        .await
        .assert_ok()
        .assert_json(json!({ "token_type": "bearer", "expires_in": 3600 }))
        .json()["access_token"]
        .as_str()
        .unwrap()
        .to_owned()
}

#[laravel::test]
async fn a_user_logs_in_refreshes_and_logs_out(app: Application) -> laravel::Result<()> {
    let user = create!(User::factory() { password: "password" }).await?;

    let token = log_in(&app, &user).await;
    app.get("/api/me")
        .token(&token)
        .await
        .assert_ok()
        .assert_json(json!({ "id": user.id, "email": user.email }))
        .assert_json_missing_path("password");

    let refreshed = app.post("/api/auth/refresh").token(&token).await.assert_ok().json()["access_token"]
        .as_str()
        .unwrap()
        .to_owned();
    assert_ne!(refreshed, token);
    app.get("/api/me")
        .token(&refreshed)
        .await
        .assert_ok()
        .assert_json(json!({ "id": user.id }));
    app.get("/api/me").token(&token).await.assert_unauthorized();

    app.post("/api/auth/logout").token(&refreshed).await.assert_no_content();
    app.get("/api/me")
        .token(&refreshed)
        .await
        .assert_unauthorized()
        .assert_exact_json(json!({ "message": "Unauthenticated." }));

    Ok(())
}

#[laravel::test]
async fn wrong_credentials_get_no_token(app: Application) -> laravel::Result<()> {
    let user = create!(User::factory() { password: "password" }).await?;

    app.post("/api/auth/login")
        .json(json!({ "email": user.email, "password": "wrong" }))
        .await
        .assert_unprocessable()
        .assert_invalid(&["email"])
        .assert_json_missing_path("access_token");

    app.post("/api/auth/login")
        .json(json!({}))
        .await
        .assert_invalid(&["email", "password"]);

    Ok(())
}

#[laravel::test]
async fn protected_routes_need_a_token(app: Application) {
    app.get("/api/me").await.assert_unauthorized();
    app.post("/api/auth/logout").await.assert_unauthorized();
    app.get("/api/me").token("not-a-jwt").await.assert_unauthorized();
}

#[laravel::test]
async fn refreshing_needs_a_valid_token(app: Application) {
    app.post("/api/auth/refresh")
        .await
        .assert_unauthorized()
        .assert_exact_json(json!({ "message": "A token is required." }));
    app.post("/api/auth/refresh")
        .token("not-a-jwt")
        .await
        .assert_unauthorized()
        .assert_exact_json(json!({ "message": "The token is invalid." }));
}

#[laravel::test]
async fn a_token_stops_working_after_an_hour_but_can_still_be_refreshed(app: Application) -> laravel::Result<()> {
    let user = create!(User::factory() { password: "password" }).await?;
    let token = log_in(&app, &user).await;

    app.travel(61.minutes());
    app.get("/api/me").token(&token).await.assert_unauthorized();

    let refreshed = app.post("/api/auth/refresh").token(&token).await.assert_ok().json()["access_token"]
        .as_str()
        .unwrap()
        .to_owned();
    app.get("/api/me").token(&refreshed).await.assert_ok();

    Ok(())
}

#[laravel::test]
async fn a_deleted_users_token_is_refused(app: Application) -> laravel::Result<()> {
    let user = create!(User::factory() { password: "password" }).await?;
    let token = log_in(&app, &user).await;

    user.delete().await?;

    app.get("/api/me").token(&token).await.assert_unauthorized();

    Ok(())
}
