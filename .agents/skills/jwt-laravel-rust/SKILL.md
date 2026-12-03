---
name: jwt-laravel-rust
description: Adds JWT authentication to Laravel for Rust APIs with the jwt-laravel-rust package (library laravel_jwt). Use when issuing, refreshing, invalidating or checking bearer tokens, protecting API routes with JwtGuard, adding custom claims, or configuring JWT_* variables.
---

# JWT authentication with `laravel_jwt`

## Setup

- Implement `laravel_jwt::JwtSubject` for the user model (`impl JwtSubject for User {}`); override
  `jwt_custom_claims` to add claims.
- Register with `.with_jwt::<model::Users<User>>()` in `src/app.rs` (import `laravel_jwt::JwtExt`). Use
  `.with_jwt_config::<model::Users<User>>(|jwt| ...)` to change `JwtConfig` in code, such as `jwt.sources`.
- Run `laravel jwt:secret` to write `JWT_SECRET` to `.env` (`--show` prints one, `--force` replaces one). For RS/ES
  algorithms set `JWT_ALGO`, `JWT_PRIVATE_KEY` and `JWT_PUBLIC_KEY` (PEM text or a path) instead.

## Routes

- Protect API routes with `route.middleware(Authenticate::via::<JwtGuard<model::Users<User>>>())`. Handlers behind it
  extract `Authenticated(user): Authenticated<User>` as usual. Don't parse tokens by hand in handlers.
- API routes have no session, so a login handler checks credentials itself (`User::first_where` and `hash::check`) and
  returns `jwt.issue(&user).await?`, with `jwt: Inject<Jwt>`. Rate limit it.
- Refresh with `jwt.refresh(jwt.token(&request)?.as_str())` on a route outside the guard, since expired tokens can be
  refreshed. Log out with `jwt.invalidate(...)` on a route inside it.
- `Token` serializes as a string and never prints its value in `Debug`. Don't log tokens.

## Tests

- Issue a token with `app.resolve::<Jwt>().await.issue(&user).await.unwrap()` and send it with `.token(token.as_str())`.
- Use `app.travel(61.minutes())` to expire tokens; `assert_unauthorized()` checks the `401`.
- Test apps need a `JWT_SECRET` of at least 32 bytes in their envs.
