# jwt-laravel-rust

A JWT authentication guard for Laravel for Rust (crate `jwt-laravel-rust`, library `laravel_jwt`), ported from
`tymon/jwt-auth`. The README's "Design decisions" section explains where it departs from it.

## Layout

- `src/token.rs` — the `Jwt` service: issue, parse, refresh, invalidate, and reading a token from a request.
- `src/claims.rs` — the claims and their time and origin checks.
- `src/blacklist.rs` — the cache-backed blacklist.
- `src/guard.rs` — `JwtGuard`, the request guard.
- `src/provider.rs` — `JwtExt` and the service provider that registers everything.
- `src/config.rs` — `JwtConfig`, read from the `JWT_*` environment variables.
- `src/command.rs` — `laravel jwt:secret`.
- `tests/` — integration tests through a test application; `tests/support/mod.rs` holds the shared setup and an
  in-memory user provider. Keys in `tests/fixtures/` are for tests only.
- `examples/demo/` — a Laravel for Rust application with login, refresh, logout and `/api/me`, and their tests.

## Commands

- Test: `cargo test --workspace --all-features`
- Lint: `cargo clippy --workspace --all-targets --all-features -- -D warnings`
- Format: `cargo fmt --all`
- Docs: `RUSTDOCFLAGS="-D warnings" cargo doc --no-deps --all-features`
- Coverage: `cargo llvm-cov --workspace --all-features --fail-under-lines 90`
- Mutants: `cargo mutants --package jwt-laravel-rust --timeout 300` (equivalent mutants are excluded in `.cargo/mutants.toml`, each with its reason)
- Dependencies: `cargo deny check`

## Conventions

- Read the current time with `laravel::now()`, never the system clock, so tests can travel in time.
- Never log or `Debug`-print tokens, secrets or private keys. `tests/redaction.rs` checks this.
- Every public item has rustdoc with an example. `#![deny(missing_docs)]` enforces the first part.
- No `utils`, `helpers` or `common` modules. Keep code in the module it belongs to.
- Lines are at most 120 characters. Comments explain why, not what.
- Use only public, documented framework APIs, except `UserProvider::__resolve`, which the session guard also uses.
- Tests are deterministic: freeze or travel the clock instead of sleeping.
