# Demo

A Laravel for Rust application that uses `jwt-laravel-rust` for an API login.

It was copied from [laravel/rust](https://github.com/laravel/rust) at commit
`53c0ea15446e62fa719844c8b0a7426e72fc8baa`, without its frontend, and uses SQLite instead of PostgreSQL.

| Route | Handler | |
|---|---|---|
| `POST /api/auth/login` | `sessions::store` | Email and password in, token out. |
| `POST /api/auth/refresh` | `token_refreshes::store` | A new token for the current one. |
| `POST /api/auth/logout` | `sessions::destroy` | Invalidates the token. |
| `GET /api/me` | `me::show` | The signed-in user. |

```shell
cp .env.example .env
laravel jwt:secret
laravel migrate
cargo run -- serve
```

`tests/auth.rs` runs the whole flow: login, me, refresh, me, logout, me.
