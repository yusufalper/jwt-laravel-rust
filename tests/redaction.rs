mod support;

use std::io::Write;
use std::sync::{Arc, Mutex};

use laravel::testing::prelude::*;
use laravel_jwt::{JwtConfig, Token};
use support::{SECRET, jwt, token_for};

#[derive(Clone, Default)]
struct Captured(Arc<Mutex<Vec<u8>>>);

impl Captured {
    fn text(&self) -> String {
        String::from_utf8(self.0.lock().unwrap().clone()).unwrap()
    }
}

impl Write for Captured {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

fn capture_logs() -> (Captured, tracing::subscriber::DefaultGuard) {
    let captured = Captured::default();
    let writer = captured.clone();
    let subscriber = tracing_subscriber::fmt()
        .with_max_level(tracing::Level::TRACE)
        .with_ansi(false)
        .with_writer(move || writer.clone())
        .finish();

    (captured, tracing::subscriber::set_default(subscriber))
}

#[laravel::test(app = support::create)]
async fn tokens_never_appear_in_debug_output(app: Application) {
    let token = token_for(&app, 1).await;

    assert_eq!(format!("{token:?}"), "Token([redacted])");
    assert_eq!(format!("{:?}", Token::from("abc")), "Token([redacted])");
    assert!(!format!("{:#?}", Some(&token)).contains(token.as_str()));
}

#[laravel::test(app = support::create)]
async fn the_secret_never_appears_in_debug_output(app: Application) {
    let config = format!("{:?}", app.config().section::<JwtConfig>());
    assert!(config.contains("secret: Some(\"[redacted]\")"), "{config}");
    assert!(!config.contains(SECRET));

    let service = format!("{:?}", *jwt(&app).await);
    assert!(service.starts_with("Jwt { config: JwtConfig {"), "{service}");
    assert!(service.contains("secret: Some(\"[redacted]\")"), "{service}");
    assert!(!service.contains(SECRET), "{service}");

    let guard = format!("{:?}", *app.resolve::<support::Guard>().await);
    assert!(
        guard.starts_with("JwtGuard { jwt: Jwt { config: JwtConfig {"),
        "{guard}"
    );
    assert!(!guard.contains(SECRET), "{guard}");
}

#[laravel::test]
async fn the_private_key_never_appears_in_debug_output() {
    let private_key = support::fixture("rs256-test-only-private.pem");
    let config = JwtConfig {
        private_key: Some(private_key.clone()),
        ..JwtConfig::default()
    };

    assert!(format!("{config:?}").contains("private_key: Some(\"[redacted]\")"));
    assert!(!format!("{config:?}").contains(private_key.lines().nth(1).unwrap()));
}

#[laravel::test(app = support::create)]
async fn refused_and_accepted_tokens_are_never_logged(app: Application) {
    let token = token_for(&app, 1).await;
    let expired = token_for(&app, 2).await;
    let (logs, _guard) = capture_logs();

    app.get("/api/me").token(token.as_str()).await.assert_ok();
    app.get("/api/me").cookie("token", token.as_str()).await.assert_ok();
    app.get("/api/me")
        .token(format!("{}x", token.as_str()))
        .await
        .assert_unauthorized();
    app.travel(2.hours());
    app.get("/api/me").token(expired.as_str()).await.assert_unauthorized();
    let error = jwt(&app).await.parse(expired.as_str()).await.unwrap_err();
    tracing::error!(error = %error, debug = ?error, "a handler logged the error");

    let logs = logs.text();
    assert!(logs.contains("refused a JWT"), "{logs}");
    assert!(logs.contains("The token has expired."), "{logs}");
    for secret in [token.as_str(), expired.as_str(), SECRET] {
        assert!(!logs.contains(secret), "{logs}");
    }
    for part in token.as_str().split('.').chain(expired.as_str().split('.').skip(1)) {
        assert!(!logs.contains(part), "{logs}");
    }
}
