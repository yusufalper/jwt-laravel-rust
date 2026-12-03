# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.1.0] - 2026-12-04

### Added

- `JwtGuard`, a request guard that authenticates requests by their token, so handlers extract `Authenticated<User>`.
- `JwtExt::with_jwt` and `JwtExt::with_jwt_config` to register the package.
- The `Jwt` service: `issue`, `parse`, `refresh`, `invalidate` and `token`.
- `JwtSubject` for custom claims and the token's subject.
- HS256/384/512, RS256/384/512 and ES256/384 signing, with `none` and mismatched algorithms refused.
- A cache-backed blacklist with a grace period for refreshed tokens.
- Tokens read from the header, the `token` query parameter and the `token` cookie, in a configurable order.
- The `jwt:secret` command.

[Unreleased]: https://github.com/yusufalper/jwt-laravel-rust/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/yusufalper/jwt-laravel-rust/releases/tag/v0.1.0
