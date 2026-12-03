mod support;

use std::path::{Path, PathBuf};

use laravel::testing::prelude::*;

fn scratch(name: &str) -> PathBuf {
    let path = std::env::temp_dir().join(format!("laravel-jwt-tests-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&path);
    std::fs::create_dir_all(&path).unwrap();

    path
}

fn app_in(path: &Path) -> Application {
    support::configure()
        .with_env("APP_BASE_PATH", path.to_string_lossy())
        .create()
}

fn secret_in(contents: &str) -> &str {
    contents
        .lines()
        .find_map(|line| line.strip_prefix("JWT_SECRET="))
        .expect("a JWT_SECRET line")
}

#[laravel::test]
async fn it_creates_env_with_a_random_64_byte_secret() {
    let path = scratch("create");
    let app = app_in(&path);

    app.command("jwt:secret")
        .await
        .assert_successful()
        .assert_error_output_contains("JWT secret set.");

    let contents = std::fs::read_to_string(path.join(".env")).unwrap();
    let secret = secret_in(&contents);
    assert_eq!(secret.len(), 128);
    assert!(secret.chars().all(|char| char.is_ascii_hexdigit()));
    app.command("jwt:secret").await.assert_output_missing(secret);

    let other = scratch("create-other");
    app_in(&other).command("jwt:secret").await.assert_successful();
    assert_ne!(secret_in(&std::fs::read_to_string(other.join(".env")).unwrap()), secret);
}

#[laravel::test]
async fn it_keeps_an_existing_secret_without_force() {
    let path = scratch("keep");
    std::fs::write(path.join(".env"), "APP_NAME=Demo\nJWT_SECRET=existing\n").unwrap();

    app_in(&path)
        .command("jwt:secret")
        .await
        .assert_exit_code(1)
        .assert_error_output_contains("Use --force to replace it.");

    assert_eq!(
        std::fs::read_to_string(path.join(".env")).unwrap(),
        "APP_NAME=Demo\nJWT_SECRET=existing\n"
    );
}

#[laravel::test]
async fn it_replaces_an_existing_secret_with_force() {
    let path = scratch("force");
    std::fs::write(path.join(".env"), "APP_NAME=Demo\nJWT_SECRET=existing\nAPP_ENV=local\n").unwrap();

    app_in(&path).command("jwt:secret --force").await.assert_successful();

    let contents = std::fs::read_to_string(path.join(".env")).unwrap();
    assert!(contents.starts_with("APP_NAME=Demo\nJWT_SECRET="));
    assert!(contents.ends_with("\nAPP_ENV=local\n"));
    assert_eq!(secret_in(&contents).len(), 128);
}

#[laravel::test]
async fn show_prints_a_secret_without_touching_env() {
    let path = scratch("show");
    std::fs::write(path.join(".env"), "JWT_SECRET=existing\n").unwrap();

    let output = app_in(&path).command("jwt:secret --show").await;

    output.assert_successful();
    let secret = output.output().trim().to_owned();
    assert_eq!(secret.len(), 128);
    assert_eq!(
        std::fs::read_to_string(path.join(".env")).unwrap(),
        "JWT_SECRET=existing\n"
    );
}

#[laravel::test]
async fn an_unreadable_env_fails_the_command() {
    let path = scratch("unreadable");
    std::fs::create_dir(path.join(".env")).unwrap();

    app_in(&path).command("jwt:secret").await.assert_failed();
}

#[cfg(unix)]
#[laravel::test]
async fn an_env_it_cannot_read_is_left_alone() {
    use std::os::unix::fs::PermissionsExt;

    let path = scratch("write-only");
    let env = path.join(".env");
    std::fs::write(&env, "JWT_SECRET=existing\n").unwrap();
    std::fs::set_permissions(&env, std::fs::Permissions::from_mode(0o200)).unwrap();

    app_in(&path).command("jwt:secret").await.assert_failed();

    std::fs::set_permissions(&env, std::fs::Permissions::from_mode(0o600)).unwrap();
    assert_eq!(std::fs::read_to_string(&env).unwrap(), "JWT_SECRET=existing\n");
}
