# jwt-laravel-rust

[![CI](https://github.com/yusufalper/jwt-laravel-rust/actions/workflows/ci.yml/badge.svg)](https://github.com/yusufalper/jwt-laravel-rust/actions/workflows/ci.yml)
[![crates.io](https://img.shields.io/crates/v/jwt-laravel-rust.svg)](https://crates.io/crates/jwt-laravel-rust)
[![docs.rs](https://img.shields.io/docsrs/jwt-laravel-rust)](https://docs.rs/jwt-laravel-rust)
[![MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

JWT authentication guard for [Laravel for Rust](https://github.com/laravel/rust), a port of
[`tymon/jwt-auth`](https://github.com/tymondesigns/jwt-auth).

- A request guard, so handlers behind it extract `Authenticated<User>` as usual.
- `issue`, `parse`, `refresh` and `invalidate` on the `Jwt` service.
- HS256/384/512, RS256/384/512 and ES256/384. `none` and any other algorithm than the configured one are refused.
- A cache-backed blacklist with a grace period for refreshed tokens.
- A `laravel jwt:secret` command.

## Install

Laravel for Rust needs Rust 1.99 or later.

```shell
cargo add jwt-laravel-rust
```

The library is imported as `laravel_jwt`.

## Quickstart

Starting from an application created with `laravel new`:

1. Let the user model be a token subject, in `src/models/user.rs`:

   ```rust
   impl laravel_jwt::JwtSubject for User {}
   ```

2. Register the package in `src/app.rs`, naming the user provider the guard uses:

   ```rust
   use laravel_jwt::JwtExt;

   Application::configure()
       // ...
       .with_jwt::<model::Users<User>>()
   ```

3. Generate a secret. It's written to `.env` as `JWT_SECRET`:

   ```shell
   laravel jwt:secret
   ```

4. Issue tokens and protect routes, in `src/routes/api.rs` (the `/version` route and the fallback come with a new
   application):

   ```rust
   use laravel::auth::Authenticate;
   use laravel::model;
   use laravel::prelude::*;
   use laravel_jwt::{Jwt, JwtGuard, Token};
   use serde_json::json;

   use crate::models::User;

   pub fn routes(route: &mut Router) {
       route.get("/version", async || Json(json!({ "laravel": laravel::VERSION })));

       route.post("/auth/refresh", async |jwt: Inject<Jwt>, request: Request| -> laravel::Result<Json<Token>> {
           Ok(Json(jwt.refresh(jwt.token(&request)?.as_str()).await?))
       });

       route.middleware(Authenticate::via::<JwtGuard<model::Users<User>>>()).group(|route| {
           route.get("/me", async |Authenticated(user): Authenticated<User>| Json(user));
           route.post("/auth/logout", async |jwt: Inject<Jwt>, request: Request| -> laravel::Result<StatusCode> {
               jwt.invalidate(jwt.token(&request)?.as_str()).await?;
               Ok(StatusCode::NO_CONTENT)
           });
       });

       route.fallback(async || laravel::abort(404));
   }
   ```

   A login handler checks the credentials and returns `jwt.issue(&user).await?`. See
   [`examples/demo`](examples/demo) for one with validation, and for the tests of the whole flow.

5. Send the token as `Authorization: Bearer <token>`.

A missing, invalid, expired or blacklisted token on a protected route gets the framework's `401`:
`{"message":"Unauthenticated."}`. Errors from `parse`, `refresh` and `invalidate` are `JwtError`s, which render as
`401` with their own message (or `500` for a configuration problem).

### Testing

```rust
use app::models::User;
use laravel::testing::prelude::*;
use laravel_jwt::Jwt;

#[laravel::test]
async fn the_profile_needs_a_token(app: Application) {
    let user = User::factory().create().await.unwrap();
    let token = app.resolve::<Jwt>().await.issue(&user).await.unwrap();

    app.get("/api/me").token(token.as_str()).await.assert_ok();
    app.get("/api/me").await.assert_unauthorized();
}
```

Tokens follow the test clock, so `app.travel(61.minutes())` expires them.

## Configuration

| Variable | Default | |
|---|---|---|
| `JWT_SECRET` | | The HMAC secret, at least 32 bytes. `laravel jwt:secret` makes one. |
| `JWT_ALGO` | `HS256` | `HS256`, `HS384`, `HS512`, `RS256`, `RS384`, `RS512`, `ES256` or `ES384`. |
| `JWT_PUBLIC_KEY` | | For RS/ES: a PEM key, or the path of one, relative to the application. |
| `JWT_PRIVATE_KEY` | | For RS/ES: a PEM key, or the path of one. |
| `JWT_TTL` | `60` | Minutes a token is valid. `never` issues tokens without `exp`. |
| `JWT_REFRESH_TTL` | `20160` | Minutes after issue that a token can still be refreshed (two weeks). |
| `JWT_LEEWAY` | `0` | Seconds of clock skew allowed for `exp`, `nbf` and `iat`. |
| `JWT_BLACKLIST_ENABLED` | `true` | Required by `invalidate` and to retire refreshed tokens. |
| `JWT_BLACKLIST_GRACE_PERIOD` | `0` | Seconds a refreshed token keeps working, for concurrent requests. |
| `JWT_ISSUER` | `APP_URL` | The `iss` claim, checked on every token. |
| `JWT_AUDIENCE` | | The `aud` claim. When set, tokens must carry exactly this value. |

> [!WARNING]
> `JWT_TTL=never` issues tokens that are valid until they're invalidated or the secret changes. Use it only with the
> blacklist on.

Everything can also be set in code, which is the only way to change where tokens are read from:

```rust
use laravel_jwt::{JwtExt, TokenSource};

Application::configure().with_jwt_config::<model::Users<User>>(|jwt| {
    jwt.sources = vec![TokenSource::Header, TokenSource::Cookie];
});
```

Tokens are read from the `Authorization: Bearer` header, then the `token` query parameter, then the `token` cookie.

Custom claims come from `JwtSubject::jwt_custom_claims`, and are available on the `Claims` that `parse` returns.

## Design decisions

The places where this port departs from `tymon/jwt-auth`, or had to choose:

- **The guard is a request guard, registered with a type.** Packages can't add guards to `AuthConfig` (it only knows
  the session guard), and the container resolves services by type. So it's `with_jwt::<model::Users<User>>()` and
  `Authenticate::via::<JwtGuard<model::Users<User>>>()`, not a `jwt` driver name. The provider is resolved the same way
  the session guard resolves it, through the framework's doc-hidden `UserProvider::__resolve`.
- **A missing secret doesn't stop the application from booting**, so that `laravel jwt:secret` can run. Issuing or
  parsing a token then fails. A secret shorter than 32 bytes, or a bad algorithm or key, is a boot error.
- **`JWT_TTL=never` turns expiry off.** The framework reads `null` and empty values as unset, so `null` would mean the
  default of 60.
- **Refreshing keeps the original `iat`**, as `tymon/jwt-auth` does, so the refresh window is counted from the first
  login and can't be extended forever.
- **The grace period applies to refreshed tokens only.** A token passed to `invalidate` stops working at once.
- **Expired tokens can be refreshed and invalidated** while their refresh window is open.
- **A token is expired at `exp + leeway`**: at that second, not after it.
- **The audience must match exactly.** `aud` is a single string.
- **Custom claims can't override registered ones.** A custom claim named `sub`, `iat`, `nbf`, `exp`, `jti`, `iss`,
  `aud` or `prv` is dropped.
- **`prv` is a hash of the user type's name**, as `tymon/jwt-auth` hashes the class name. Renaming or moving the type
  invalidates its tokens.
- **Blacklist entries live until the token is useless**: until it can neither be used nor refreshed. For tokens that
  never expire that's 100 years.
- **Secrets are 64 random bytes in hex.** `tymon/jwt-auth` uses a base64 string; hex is safe in any `.env`.
- **Keys may be PEM text or a file path.** Values starting with `-----BEGIN` are keys, anything else is a path.
- **`JWT_ISSUER` and `JWT_AUDIENCE` are additions.** `tymon/jwt-auth` uses the request URL as the issuer, which
  breaks behind proxies and across hosts.
- **Time comes from `laravel::now()`**, so the framework's test clock controls expiry.
- **Crypto uses `jsonwebtoken`'s pure Rust backend.**

## Limitations

- No JWE (encrypted tokens), no JWKS, and one user provider per application: these are out of scope.
- A token sent in the query string can end up in proxy logs and browser history. The framework itself logs only the
  path. Remove `TokenSource::Query` if you don't need it.
- The blacklist lives in the cache, so it's only as durable and as shared as the cache store. With the in-memory
  store, invalidated tokens work again after a restart and on other instances.
- Refresh tokens aren't separate from access tokens: refreshing is done with the access token itself, as in
  `tymon/jwt-auth`.
- The demo's login isn't rate limited.

## Agent skill

[`.agents/skills/jwt-laravel-rust/SKILL.md`](.agents/skills/jwt-laravel-rust/SKILL.md) teaches coding agents to use
this package. Copy it into your application's skills:

```shell
mkdir -p .agents/skills/jwt-laravel-rust
curl -fsSL https://raw.githubusercontent.com/yusufalper/jwt-laravel-rust/main/.agents/skills/jwt-laravel-rust/SKILL.md \
  -o .agents/skills/jwt-laravel-rust/SKILL.md
```

## License

MIT
