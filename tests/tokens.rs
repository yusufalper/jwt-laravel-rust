mod support;

use laravel::testing::prelude::*;
use std::time::Duration;

use laravel_jwt::{JwtError, JwtExt};
use proptest::prelude::*;
use proptest::strategy::ValueTree;
use proptest::test_runner::TestRunner;
use serde_json::{Map, Value};
use support::{User, Users, jwt, token_for};

fn refused(error: laravel::Error) -> JwtError {
    error
        .downcast_ref::<JwtError>()
        .cloned()
        .expect("the error is a JwtError")
}

#[laravel::test(app = support::create)]
async fn an_issued_token_parses_back_to_its_claims(app: Application) -> laravel::Result<()> {
    app.freeze_second();
    let now = laravel::now().timestamp().as_second();
    let jwt = jwt(&app).await;

    let token = jwt.issue(&User::new(7)).await?;
    let claims = jwt.parse(token.as_str()).await?;

    assert_eq!(claims.sub, "7");
    assert_eq!((claims.iat, claims.nbf, claims.exp), (now, now, Some(now + 3_600)));
    assert_eq!(claims.iss, "http://localhost");
    assert_eq!(claims.jti.len(), 32);
    assert_ne!(jwt.issue(&User::new(7)).await?, token);

    Ok(())
}

#[laravel::test(app = support::create)]
async fn custom_claims_round_trip(app: Application) -> laravel::Result<()> {
    let jwt = jwt(&app).await;
    let mut runner = TestRunner::deterministic();
    let strategy = prop::collection::btree_map(
        "[a-z][a-z_]{0,10}",
        prop_oneof![
            any::<bool>().prop_map(Value::from),
            any::<i64>().prop_map(Value::from),
            ".{0,20}".prop_map(Value::from)
        ],
        0..6,
    );

    for _ in 0..64 {
        let claims: Map<String, Value> = strategy
            .new_tree(&mut runner)
            .unwrap()
            .current()
            .into_iter()
            .filter(|(name, _)| !["sub", "iat", "nbf", "exp", "jti", "iss", "aud", "prv"].contains(&name.as_str()))
            .collect();
        let user = User {
            claims: claims.clone(),
            ..User::new(3)
        };

        let parsed = jwt.parse(jwt.issue(&user).await?.as_str()).await?;

        assert_eq!(parsed.custom, claims);
    }

    Ok(())
}

#[laravel::test(app = support::create)]
async fn registered_claims_cannot_be_overridden_by_custom_ones(app: Application) -> laravel::Result<()> {
    let jwt = jwt(&app).await;
    let user = User {
        claims: Map::from_iter([
            ("sub".to_owned(), Value::from("99")),
            ("role".to_owned(), Value::from("x")),
        ]),
        ..User::new(4)
    };

    let claims = jwt.parse(jwt.issue(&user).await?.as_str()).await?;

    assert_eq!(claims.sub, "4");
    assert_eq!(claims.custom, Map::from_iter([("role".to_owned(), Value::from("x"))]));

    Ok(())
}

fn leeway_app() -> Application {
    support::configure().with_env("JWT_LEEWAY", "60").create()
}

#[laravel::test(app = leeway_app)]
async fn tokens_expire_after_the_ttl_plus_the_leeway(app: Application) -> laravel::Result<()> {
    app.freeze_second();
    let jwt = jwt(&app).await;
    let token = jwt.issue(&User::new(1)).await?;

    app.travel(61.minutes()).travel((-1).seconds());
    jwt.parse(token.as_str()).await?;
    app.get("/api/me").token(token.as_str()).await.assert_ok();

    app.travel(1.second());
    assert_eq!(refused(jwt.parse(token.as_str()).await.unwrap_err()), JwtError::Expired);

    app.travel(1.second());
    assert_eq!(refused(jwt.parse(token.as_str()).await.unwrap_err()), JwtError::Expired);
    app.get("/api/me").token(token.as_str()).await.assert_unauthorized();

    Ok(())
}

#[laravel::test(app = leeway_app)]
async fn tokens_whose_nbf_is_in_the_future_are_refused(app: Application) -> laravel::Result<()> {
    app.freeze_second();
    let jwt = jwt(&app).await;
    let token = jwt.issue(&User::new(1)).await?;

    app.travel((-60).seconds());
    jwt.parse(token.as_str()).await?;

    app.travel((-1).seconds());
    assert_eq!(
        refused(jwt.parse(token.as_str()).await.unwrap_err()),
        JwtError::NotYetValid
    );
    app.get("/api/me").token(token.as_str()).await.assert_unauthorized();

    Ok(())
}

fn never_expiring_app() -> Application {
    support::configure().with_env("JWT_TTL", "never").create()
}

#[laravel::test(app = never_expiring_app)]
async fn a_disabled_ttl_issues_tokens_that_never_expire(app: Application) -> laravel::Result<()> {
    let jwt = jwt(&app).await;
    let token = jwt.issue(&User::new(1)).await?;

    app.travel(365.days());

    assert_eq!(jwt.parse(token.as_str()).await?.exp, None);

    Ok(())
}

#[laravel::test(app = support::create)]
async fn refreshing_within_the_window_issues_a_new_token_and_blacklists_the_old_one(
    app: Application,
) -> laravel::Result<()> {
    app.freeze_second();
    let issued_at = laravel::now().timestamp().as_second();
    let jwt = jwt(&app).await;
    let old = token_for(&app, 1).await;
    let old_claims = jwt.parse(old.as_str()).await?;

    app.travel(10.minutes());
    let new = jwt.refresh(old.as_str()).await?;

    let claims = jwt.parse(new.as_str()).await?;
    assert_eq!(claims.sub, "1");
    assert_eq!(claims.iat, issued_at);
    assert_ne!(claims.jti, old_claims.jti);
    assert_eq!(
        refused(jwt.parse(old.as_str()).await.unwrap_err()),
        JwtError::Blacklisted
    );
    assert_eq!(
        refused(jwt.refresh(old.as_str()).await.unwrap_err()),
        JwtError::Blacklisted
    );
    app.get("/api/me")
        .token(new.as_str())
        .await
        .assert_ok()
        .assert_json(json!({ "id": 1 }));
    app.get("/api/me").token(old.as_str()).await.assert_unauthorized();

    Ok(())
}

#[laravel::test(app = support::create)]
async fn refreshing_after_the_window_is_refused(app: Application) -> laravel::Result<()> {
    app.freeze_second();
    let jwt = jwt(&app).await;
    let token = token_for(&app, 1).await;
    let refreshed = jwt.refresh(token.as_str()).await?;

    app.travel(14.days()).travel((-1).seconds());
    let last = jwt.refresh(refreshed.as_str()).await?;

    app.travel(1.second());
    assert_eq!(
        refused(jwt.refresh(last.as_str()).await.unwrap_err()),
        JwtError::RefreshExpired
    );

    Ok(())
}

fn grace_app() -> Application {
    support::configure()
        .with_env("JWT_BLACKLIST_GRACE_PERIOD", "30")
        .create()
}

#[laravel::test(app = grace_app)]
async fn a_refreshed_token_keeps_working_during_the_grace_period(app: Application) -> laravel::Result<()> {
    app.freeze_second();
    let jwt = jwt(&app).await;
    let old = token_for(&app, 1).await;

    jwt.refresh(old.as_str()).await?;

    app.travel(29.seconds());
    jwt.parse(old.as_str()).await?;
    app.get("/api/me").token(old.as_str()).await.assert_ok();

    app.travel(1.second());
    assert_eq!(
        refused(jwt.parse(old.as_str()).await.unwrap_err()),
        JwtError::Blacklisted
    );
    app.get("/api/me").token(old.as_str()).await.assert_unauthorized();

    Ok(())
}

fn endless_grace_app() -> Application {
    support::base()
        .with_jwt_config::<Users<User>>(|jwt| jwt.blacklist_grace_period = Duration::MAX)
        .create()
}

#[laravel::test(app = endless_grace_app)]
async fn a_grace_period_too_long_for_a_timestamp_never_ends(app: Application) -> laravel::Result<()> {
    let jwt = jwt(&app).await;
    let old = token_for(&app, 1).await;

    jwt.refresh(old.as_str()).await?;

    app.travel(59.minutes());
    jwt.parse(old.as_str()).await?;

    Ok(())
}

#[laravel::test(app = support::create)]
async fn an_invalidated_token_is_refused_at_once(app: Application) -> laravel::Result<()> {
    let jwt = jwt(&app).await;
    let token = token_for(&app, 1).await;

    jwt.invalidate(token.as_str()).await?;

    assert_eq!(
        refused(jwt.parse(token.as_str()).await.unwrap_err()),
        JwtError::Blacklisted
    );
    assert_eq!(
        refused(jwt.refresh(token.as_str()).await.unwrap_err()),
        JwtError::Blacklisted
    );
    assert_eq!(
        refused(jwt.invalidate(token.as_str()).await.unwrap_err()),
        JwtError::Blacklisted
    );
    app.get("/api/me").token(token.as_str()).await.assert_unauthorized();

    Ok(())
}

#[laravel::test(app = support::create)]
async fn an_expired_token_can_still_be_invalidated_so_it_cannot_be_refreshed(app: Application) -> laravel::Result<()> {
    let jwt = jwt(&app).await;
    let token = token_for(&app, 1).await;

    app.travel(2.hours());
    jwt.invalidate(token.as_str()).await?;

    assert_eq!(
        refused(jwt.refresh(token.as_str()).await.unwrap_err()),
        JwtError::Blacklisted
    );

    Ok(())
}

#[laravel::test(app = support::create)]
async fn the_blacklist_forgets_tokens_once_they_are_useless(app: Application) -> laravel::Result<()> {
    let jwt = jwt(&app).await;
    let token = token_for(&app, 1).await;
    let jti = jwt.parse(token.as_str()).await?.jti;

    jwt.invalidate(token.as_str()).await?;
    assert!(laravel::cache::has(&format!("jwt:blacklist:{jti}")).await?);

    app.travel(14.days()).travel(1.second());
    assert!(!laravel::cache::has(&format!("jwt:blacklist:{jti}")).await?);

    Ok(())
}

fn blacklist_disabled_app() -> Application {
    support::configure().with_env("JWT_BLACKLIST_ENABLED", "false").create()
}

#[laravel::test(app = blacklist_disabled_app)]
async fn without_the_blacklist_old_tokens_keep_working_and_cannot_be_invalidated(
    app: Application,
) -> laravel::Result<()> {
    let jwt = jwt(&app).await;
    let token = token_for(&app, 1).await;

    jwt.refresh(token.as_str()).await?;
    jwt.parse(token.as_str()).await?;

    let error = jwt.invalidate(token.as_str()).await.unwrap_err();
    assert!(matches!(error.downcast_ref::<JwtError>(), Some(JwtError::Config(_))));

    Ok(())
}
