use laravel::Application;
use laravel::console::{Console, clap};

use crate::token::{hex, random};

/// Generate a secret for signing tokens.
#[derive(clap::Parser)]
#[command(name = "jwt:secret")]
pub(crate) struct JwtSecret {
    /// Print the secret without changing `.env`.
    #[arg(long)]
    show: bool,
    /// Replace an existing secret, which invalidates every token issued with it.
    #[arg(long)]
    force: bool,
}

#[laravel::console::command]
impl JwtSecret {
    async fn handle(self, app: &Application, console: &mut Console) -> laravel::Result<u8> {
        let secret = hex(&random::<64>()?);
        if self.show {
            console.line(secret);
            return Ok(0);
        }

        let path = app.config().app.base_path.join(".env");
        let contents = match std::fs::read_to_string(&path) {
            Ok(contents) => contents,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => String::new(),
            Err(error) => return Err(error.into()),
        };

        let Some(contents) = with_secret(&contents, &secret, self.force) else {
            console.error("`JWT_SECRET` is already set. Use --force to replace it.");
            return Ok(1);
        };

        std::fs::write(&path, contents)?;
        console.success("JWT secret set.");

        Ok(0)
    }
}

/// The `.env` contents with `JWT_SECRET` set, or `None` when it already has a value and `force` is off.
fn with_secret(contents: &str, secret: &str, force: bool) -> Option<String> {
    let line = format!("JWT_SECRET={secret}");
    let mut found = false;
    let mut lines = Vec::new();

    for existing in contents.lines() {
        match existing.trim_start().strip_prefix("JWT_SECRET=") {
            Some(value) if !found => {
                if !value.trim().is_empty() && !force {
                    return None;
                }
                found = true;
                lines.push(line.as_str());
            }
            _ => lines.push(existing),
        }
    }
    if !found {
        lines.push(&line);
    }

    Some(lines.join("\n") + "\n")
}

#[cfg(test)]
mod tests {
    use super::with_secret;

    #[test]
    fn a_missing_secret_is_appended() {
        assert_eq!(with_secret("", "abc", false).as_deref(), Some("JWT_SECRET=abc\n"));
        assert_eq!(
            with_secret("APP_NAME=x\n", "abc", false).as_deref(),
            Some("APP_NAME=x\nJWT_SECRET=abc\n")
        );
    }

    #[test]
    fn an_empty_secret_is_filled_in_place() {
        let contents = "APP_NAME=x\nJWT_SECRET=\nAPP_ENV=local";

        assert_eq!(
            with_secret(contents, "abc", false).as_deref(),
            Some("APP_NAME=x\nJWT_SECRET=abc\nAPP_ENV=local\n")
        );
        assert_eq!(
            with_secret("JWT_SECRET=  ", "abc", false).as_deref(),
            Some("JWT_SECRET=abc\n")
        );
    }

    #[test]
    fn an_existing_secret_is_kept_unless_forced() {
        assert_eq!(with_secret("JWT_SECRET=old\n", "abc", false), None);
        assert_eq!(with_secret("  JWT_SECRET=old\n", "abc", false), None);
        assert_eq!(
            with_secret("JWT_SECRET=old\nX=1\n", "abc", true).as_deref(),
            Some("JWT_SECRET=abc\nX=1\n")
        );
    }

    #[test]
    fn only_the_first_secret_line_is_replaced() {
        assert_eq!(
            with_secret("JWT_SECRET=\nJWT_SECRET=old\n", "abc", false).as_deref(),
            Some("JWT_SECRET=abc\nJWT_SECRET=old\n")
        );
    }
}
