mod support;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use laravel::testing::prelude::*;
use laravel_jwt::{Claims, JwtError};
use support::{Admin, SECRET, User, Users, fixture, jwt, token_for};

async fn assert_refused(app: &Application, token: &str) {
    let error = jwt(app).await.parse(token).await.unwrap_err();
    assert_eq!(error.downcast_ref::<JwtError>(), Some(&JwtError::Invalid));

    app.get("/api/me")
        .token(token)
        .await
        .assert_unauthorized()
        .assert_exact_json(json!({ "message": "Unauthenticated." }));
}

fn sign(algorithm: jsonwebtoken::Algorithm, key: &[u8], claims: &Claims) -> String {
    let key = jsonwebtoken::EncodingKey::from_secret(key).unwrap();

    jsonwebtoken::encode(&jsonwebtoken::Header::new(algorithm), claims, &key).unwrap()
}

#[laravel::test(app = support::create)]
async fn a_valid_token_authenticates(app: Application) {
    let token = token_for(&app, 1).await;

    app.get("/api/me")
        .token(token.as_str())
        .await
        .assert_ok()
        .assert_json(json!({ "id": 1, "email": "user1@example.com" }));
}

#[laravel::test(app = support::create)]
async fn a_request_without_a_token_is_unauthenticated(app: Application) {
    app.get("/api/me")
        .await
        .assert_unauthorized()
        .assert_exact_json(json!({ "message": "Unauthenticated." }));
}

#[laravel::test(app = support::create)]
async fn a_signature_with_one_changed_byte_is_refused(app: Application) {
    let token = token_for(&app, 1).await;
    let (unsigned, signature) = token.as_str().rsplit_once('.').unwrap();
    let mut signature = URL_SAFE_NO_PAD.decode(signature).unwrap();
    signature[0] ^= 0x01;

    assert_refused(&app, &format!("{unsigned}.{}", URL_SAFE_NO_PAD.encode(signature))).await;
}

#[laravel::test(app = support::create)]
async fn a_changed_payload_is_refused(app: Application) -> laravel::Result<()> {
    let token = token_for(&app, 1).await;
    let claims = jwt(&app).await.parse(token.as_str()).await?;
    let mut parts: Vec<&str> = token.as_str().split('.').collect();
    let forged = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&Claims {
        sub: "2".to_owned(),
        ..claims
    })?);
    parts[1] = &forged;

    assert_refused(&app, &parts.join(".")).await;

    Ok(())
}

#[laravel::test(app = support::create)]
async fn an_unsigned_none_token_is_refused(app: Application) {
    let token = token_for(&app, 1).await;
    let payload = token.as_str().split('.').nth(1).unwrap();
    let header = URL_SAFE_NO_PAD.encode(br#"{"alg":"none","typ":"JWT"}"#);

    assert_refused(&app, &format!("{header}.{payload}.")).await;
    assert_refused(&app, &format!("{header}.{payload}")).await;
}

#[laravel::test(app = support::create)]
async fn a_token_signed_with_another_hmac_algorithm_is_refused(app: Application) -> laravel::Result<()> {
    let claims = jwt(&app).await.parse(token_for(&app, 1).await.as_str()).await?;

    assert_refused(&app, &sign(jsonwebtoken::Algorithm::HS512, SECRET.as_bytes(), &claims)).await;

    Ok(())
}

#[laravel::test(app = support::create)]
async fn a_token_signed_with_another_secret_is_refused(app: Application) -> laravel::Result<()> {
    let claims = jwt(&app).await.parse(token_for(&app, 1).await.as_str()).await?;

    assert_refused(
        &app,
        &sign(
            jsonwebtoken::Algorithm::HS256,
            b"another-secret-of-at-least-32-bytes!!",
            &claims,
        ),
    )
    .await;

    Ok(())
}

#[laravel::test(app = support::create)]
async fn malformed_tokens_are_refused(app: Application) {
    for token in [
        "abc",
        "a.b.c",
        "!!!.@@@.###",
        "eyJhbGciOiJIUzI1NiJ9.%%%.sig",
        "....",
        "ey.ey.ey",
    ] {
        assert_refused(&app, token).await;
    }
}

fn rs256_app() -> Application {
    support::configure()
        .with_envs([
            ("JWT_ALGO", "RS256"),
            ("JWT_PUBLIC_KEY", "tests/fixtures/rs256-test-only-public.pem"),
            ("JWT_PRIVATE_KEY", "tests/fixtures/rs256-test-only-private.pem"),
        ])
        .create()
}

#[laravel::test(app = rs256_app)]
async fn an_hmac_token_signed_with_the_rsa_public_key_is_refused(app: Application) -> laravel::Result<()> {
    let token = token_for(&app, 1).await;
    app.get("/api/me").token(token.as_str()).await.assert_ok();
    let claims = jwt(&app).await.parse(token.as_str()).await?;

    let public_key = fixture("rs256-test-only-public.pem");
    assert_refused(
        &app,
        &sign(jsonwebtoken::Algorithm::HS256, public_key.as_bytes(), &claims),
    )
    .await;

    Ok(())
}

fn other_issuer_app() -> Application {
    support::configure()
        .with_env("JWT_ISSUER", "https://other.example")
        .create()
}

fn audience_app(audience: &'static str) -> impl Fn() -> Application {
    move || support::configure().with_env("JWT_AUDIENCE", audience).create()
}

#[laravel::test(app = support::create)]
async fn tokens_for_another_issuer_or_audience_are_refused(app: Application) {
    let foreign = other_issuer_app();
    let from_other_issuer = token_for(&foreign, 1).await;
    assert_refused(&app, from_other_issuer.as_str()).await;

    let mobile = audience_app("mobile")();
    let for_mobile = token_for(&mobile, 1).await;
    assert_refused(&app, for_mobile.as_str()).await;

    let web = audience_app("web")();
    assert_refused(&web, for_mobile.as_str()).await;
    mobile.get("/api/me").token(for_mobile.as_str()).await.assert_ok();
}

#[laravel::test(app = support::create)]
async fn a_token_issued_for_another_user_type_is_refused(app: Application) -> laravel::Result<()> {
    let token = jwt(&app).await.issue(&Admin { id: 1 }).await?;

    app.get("/api/me").token(token.as_str()).await.assert_unauthorized();

    Ok(())
}

#[laravel::test(app = support::create)]
async fn the_token_of_a_deleted_user_is_refused(app: Application) {
    let token = token_for(&app, 2).await;
    app.get("/api/me").token(token.as_str()).await.assert_ok();

    app.resolve::<Users<User>>().await.delete(2);

    app.get("/api/me").token(token.as_str()).await.assert_unauthorized();
}

#[laravel::test(app = support::create)]
async fn a_token_whose_subject_is_not_an_id_is_refused(app: Application) -> laravel::Result<()> {
    let claims = jwt(&app).await.parse(token_for(&app, 1).await.as_str()).await?;
    let token = sign(
        jsonwebtoken::Algorithm::HS256,
        SECRET.as_bytes(),
        &Claims {
            sub: "abc".to_owned(),
            ..claims
        },
    );

    jwt(&app).await.parse(&token).await?;
    app.get("/api/me").token(&token).await.assert_unauthorized();

    Ok(())
}

fn broken_cache() -> Application {
    support::configure()
        .with_envs([
            ("CACHE_STORE", "database"),
            ("DB_CONNECTION", "sqlite"),
            ("DATABASE_URL", "sqlite::memory:"),
        ])
        .create()
}

#[laravel::test(app = broken_cache)]
async fn a_failing_blacklist_is_a_server_error_not_a_refusal(app: Application) {
    let token = token_for(&app, 1).await;

    let error = jwt(&app).await.parse(token.as_str()).await.unwrap_err();
    assert!(error.downcast_ref::<JwtError>().is_none());

    app.get("/api/me").token(token.as_str()).await.assert_server_error();
}
