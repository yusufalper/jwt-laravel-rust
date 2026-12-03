mod support;

use laravel::testing::prelude::*;
use laravel_jwt::{Algorithm, Jwt, JwtConfig, JwtError};
use support::{fixture, jwt, token_for};

async fn boot_error(app: Application) -> String {
    app.boot().await.expect_err("booting should fail").to_string()
}

#[laravel::test]
async fn a_secret_shorter_than_32_bytes_stops_the_application_from_booting() {
    let error = boot_error(support::configure().with_env("JWT_SECRET", "x".repeat(31)).create()).await;

    assert!(error.contains("`JWT_SECRET` must be at least 32 bytes long"), "{error}");
    assert!(!error.contains(&"x".repeat(31)), "{error}");
}

#[laravel::test]
async fn a_32_byte_secret_boots() {
    support::configure()
        .with_env("JWT_SECRET", "x".repeat(32))
        .create()
        .boot()
        .await
        .unwrap();
}

fn without_secret() -> Application {
    support::configure().with_env("JWT_SECRET", "").create()
}

#[laravel::test(app = without_secret)]
async fn a_missing_secret_boots_so_jwt_secret_can_run_but_tokens_fail(app: Application) {
    app.get("/api/me").token("anything").await.assert_server_error();

    let error = laravel::resolve::<Jwt>().await.unwrap_err();
    assert!(error.to_string().contains("run `laravel jwt:secret`"), "{error}");
}

#[laravel::test]
async fn an_unknown_algorithm_stops_the_application_from_booting() {
    let error = support::configure()
        .with_env("JWT_ALGO", "none")
        .try_create()
        .unwrap_err()
        .to_string();

    assert!(error.contains("JWT_ALGO"), "{error}");
}

#[laravel::test]
async fn an_asymmetric_algorithm_without_keys_stops_the_application_from_booting() {
    let error = boot_error(support::configure().with_env("JWT_ALGO", "RS256").create()).await;
    assert!(error.contains("`JWT_PRIVATE_KEY` isn't set"), "{error}");

    let error = boot_error(
        support::configure()
            .with_envs([
                ("JWT_ALGO", "ES256"),
                ("JWT_PRIVATE_KEY", "tests/fixtures/es256-test-only-private.pem"),
            ])
            .create(),
    )
    .await;
    assert!(error.contains("`JWT_PUBLIC_KEY` isn't set"), "{error}");
}

#[laravel::test]
async fn unreadable_or_mismatched_keys_stop_the_application_from_booting() {
    let missing_file = support::configure()
        .with_envs([
            ("JWT_ALGO", "RS256"),
            ("JWT_PRIVATE_KEY", "tests/fixtures/missing.pem"),
            ("JWT_PUBLIC_KEY", "tests/fixtures/rs256-test-only-public.pem"),
        ])
        .create();
    assert!(
        boot_error(missing_file)
            .await
            .contains("`JWT_PRIVATE_KEY` names a file that can't be read")
    );

    let ec_keys_for_rsa = support::configure()
        .with_envs([
            ("JWT_ALGO", "RS256"),
            ("JWT_PRIVATE_KEY", "tests/fixtures/es256-test-only-private.pem"),
            ("JWT_PUBLIC_KEY", "tests/fixtures/rs256-test-only-public.pem"),
        ])
        .create();
    assert!(
        boot_error(ec_keys_for_rsa)
            .await
            .contains("`JWT_PRIVATE_KEY` isn't a valid PEM key for RS256")
    );

    let rsa_public_key_for_ec = support::configure()
        .with_envs([
            ("JWT_ALGO", "ES256"),
            ("JWT_PRIVATE_KEY", "tests/fixtures/es256-test-only-private.pem"),
            ("JWT_PUBLIC_KEY", "tests/fixtures/rs256-test-only-public.pem"),
        ])
        .create();
    assert!(
        boot_error(rsa_public_key_for_ec)
            .await
            .contains("`JWT_PUBLIC_KEY` isn't a valid PEM key for ES256")
    );
}

fn rs256_app() -> Application {
    support::configure()
        .with_envs([
            ("JWT_ALGO", "rs256"),
            ("JWT_PUBLIC_KEY", "tests/fixtures/rs256-test-only-public.pem"),
            ("JWT_PRIVATE_KEY", "tests/fixtures/rs256-test-only-private.pem"),
        ])
        .create()
}

fn es256_app() -> Application {
    support::configure()
        .with_envs([
            ("JWT_ALGO", "ES256".to_owned()),
            ("JWT_PUBLIC_KEY", fixture("es256-test-only-public.pem")),
            ("JWT_PRIVATE_KEY", fixture("es256-test-only-private.pem")),
        ])
        .create()
}

#[laravel::test(app = rs256_app)]
async fn rs256_tokens_round_trip_with_keys_read_from_files(app: Application) {
    let token = token_for(&app, 1).await;

    assert_eq!(header_algorithm(token.as_str()), "RS256");
    app.get("/api/me").token(token.as_str()).await.assert_ok();
}

#[laravel::test(app = es256_app)]
async fn es256_tokens_round_trip_with_keys_given_as_pem_text(app: Application) {
    let token = token_for(&app, 1).await;

    assert_eq!(header_algorithm(token.as_str()), "ES256");
    app.get("/api/me").token(token.as_str()).await.assert_ok();
}

#[laravel::test]
async fn every_hmac_algorithm_signs_with_its_own_header() {
    for (name, algorithm) in [
        ("HS256", Algorithm::HS256),
        ("HS384", Algorithm::HS384),
        ("HS512", Algorithm::HS512),
    ] {
        let app = support::configure().with_env("JWT_ALGO", name).create();
        assert_eq!(app.config().section::<JwtConfig>().algo, algorithm);

        let token = app.scope(async || token_for(&app, 1).await).await;

        assert_eq!(header_algorithm(token.as_str()), name);
        app.get("/api/me").token(token.as_str()).await.assert_ok();
    }
}

#[laravel::test]
async fn tokens_of_one_rsa_strength_are_refused_by_another() {
    let rs512 = |algo: &'static str| {
        support::configure()
            .with_envs([
                ("JWT_ALGO", algo),
                ("JWT_PUBLIC_KEY", "tests/fixtures/rs256-test-only-public.pem"),
                ("JWT_PRIVATE_KEY", "tests/fixtures/rs256-test-only-private.pem"),
            ])
            .create()
    };
    let (rs384, rs512) = (rs512("RS384"), rs512("RS512"));

    let token = rs384.scope(async || token_for(&rs384, 1).await).await;
    assert_eq!(header_algorithm(token.as_str()), "RS384");
    rs384.get("/api/me").token(token.as_str()).await.assert_ok();

    let error = rs512
        .scope(async || jwt(&rs512).await.parse(token.as_str()).await.unwrap_err())
        .await;
    assert_eq!(error.downcast_ref::<JwtError>(), Some(&JwtError::Invalid));
}

fn es384_with_a_p256_key() -> Application {
    support::configure()
        .with_envs([
            ("JWT_ALGO", "ES384"),
            ("JWT_PUBLIC_KEY", "tests/fixtures/es256-test-only-public.pem"),
            ("JWT_PRIVATE_KEY", "tests/fixtures/es256-test-only-private.pem"),
        ])
        .create()
}

#[laravel::test(app = es384_with_a_p256_key)]
async fn es384_cannot_sign_with_a_p256_key(app: Application) {
    let error = jwt(&app).await.issue(&support::User::new(1)).await.unwrap_err();

    assert_eq!(
        error.downcast_ref::<JwtError>(),
        Some(&JwtError::Config("The token couldn't be signed.".to_owned()))
    );
}

#[laravel::test]
async fn the_environment_sets_every_option() {
    let app = support::configure()
        .with_envs([
            ("JWT_TTL", "15"),
            ("JWT_REFRESH_TTL", "120"),
            ("JWT_LEEWAY", "30"),
            ("JWT_BLACKLIST_ENABLED", "false"),
            ("JWT_BLACKLIST_GRACE_PERIOD", "10"),
            ("JWT_ISSUER", "https://api.example"),
            ("JWT_AUDIENCE", "mobile"),
        ])
        .create();
    let config = app.config().section::<JwtConfig>().clone();

    assert_eq!(config.ttl, Some(std::time::Duration::from_secs(900)));
    assert_eq!(config.refresh_ttl, std::time::Duration::from_secs(7_200));
    assert_eq!(config.leeway, std::time::Duration::from_secs(30));
    assert!(!config.blacklist_enabled);
    assert_eq!(config.blacklist_grace_period, std::time::Duration::from_secs(10));
    assert_eq!(config.issuer, "https://api.example");
    assert_eq!(config.audience.as_deref(), Some("mobile"));
}

#[laravel::test]
async fn defaults_apply_when_the_environment_is_silent() {
    let app = support::configure().with_env("APP_URL", "https://app.example").create();
    let config = app.config().section::<JwtConfig>().clone();

    assert_eq!(
        config,
        JwtConfig {
            secret: config.secret.clone(),
            issuer: "https://app.example".to_owned(),
            ..JwtConfig::default()
        }
    );
}

#[laravel::test]
async fn an_invalid_ttl_stops_the_application_from_booting() {
    let error = support::configure()
        .with_env("JWT_TTL", "soon")
        .try_create()
        .unwrap_err()
        .to_string();

    assert!(error.contains("JWT_TTL"), "{error}");
}

fn header_algorithm(token: &str) -> String {
    use base64::Engine;

    let header = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(token.split('.').next().unwrap())
        .unwrap();

    serde_json::from_slice::<serde_json::Value>(&header).unwrap()["alg"]
        .as_str()
        .unwrap()
        .to_owned()
}
