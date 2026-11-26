# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Overview

`keycloak-session` is a generic library for Actix-web 4 apps. It provides Keycloak (OIDC) login in the BFF pattern, with server-side sessions and CSRF protection.

- The server runs the authorization code flow with PKCE.
- The SPA only ever gets an http-only session cookie and a CSRF token.
- The README is the user documentation. It covers the routes, cookies, store schema, Keycloak setup, limits and accepted risks. Keep it in sync with every behavior change.

Future consumers are small backends, which will probably use Postgres.

**Keep it generic.** Nothing app-specific belongs in the library: no app names, roles, env variable names or table names. The app supplies all of these through `AuthConfig` and `AuthStore`.

## Commands

- `cargo test` runs the unit tests, the HTTP tests in `src/tests.rs` and the mock IdP tests in `src/tests/idp.rs`.
- `cargo test --features dev-login` also runs the dev-login tests.
- `cargo test --test keycloak -- --ignored` runs the login and logout against a real Keycloak (testcontainers, needs
  Docker, ~20 s). Run it after any change to the flow or to `Oidc`.
- `cargo clippy --all-targets` and `cargo clippy --all-targets --features dev-login,test-support` must both report 0 warnings.
- `cargo fmt --all` formats the code; the style is in `.rustfmt.toml`. Run it before every commit.

## Architecture

- **`lib.rs`**
  - `Authenticator`, an `Arc` over its inner state. Build it once outside `HttpServer::new` and register it with `configure`.
  - `create_session` and the `NewSession` re-export exist only under `cfg(any(test, feature = "test-support"))`.
- **`config.rs`**
  - `AuthConfig` (built with `AuthConfig::new(cookie_prefix)`), `OidcConfig` and `Environment`.
  - Validation returns `ConfigError`, a `#[non_exhaustive]` enum.
  - `session_ttl` is a `std::time::Duration` between 60 s and 365 days.
- **`oidc.rs`**
  - Discovery, the login and callback flow, ID token checks (RS256 only), the role check, and the end-session URL.
  - `Oidc::new` takes `&AuthConfig` and returns a `ConfigError` on failure. It reads no env variables and never panics.
- **`routes.rs`**
  - The login, callback and logout routes, plus dev-login behind the `dev-login` feature.
  - The signed state cookie, and the in-memory record of used states.
- **`session.rs`**
  - The `AuthSession` extractor, which checks the CSRF token on unsafe methods.
  - `AuthError` maps to 401 `unauthenticated`, 403 `csrf_invalid` or 500 `internal_error` (store failure) as JSON.
  - `find_session` returns `Result`: a store failure must never look like "no session".
  - `NewSession` has a redacting `Debug`.
- **`store.rs`**
  - The `AuthStore` trait (`async_trait`, shared as `Arc<dyn AuthStore>`) and `StoredSession`.
  - `StoreError` is a newtype over `Box<dyn Error + Send + Sync>`. Its `Display` prints the whole source chain.
  - `account_exists` has a default that refuses every account; only dev-login needs it.
- **`src/tests.rs`**
  - HTTP tests against an in-memory `MemoryStore`.
  - The `fail_find` and `fail_delete` flags simulate store failures.
- **`src/tests/idp.rs`**
  - The full login against a mock IdP (discovery, JWKS, token endpoint), signed with the test-only keys in `src/tests/`.
  - The JWKS-rotation retry is not covered, because a forced refresh needs metadata older than 10 s.
- **`tests/keycloak.rs`**
  - Login, SSO, logout and a user without the role against Keycloak, through the public API only.
  - testcontainers starts the Keycloak image pinned in the test and imports `tests/keycloak/realm.json`.
  - Keycloak never calls the app: the test plays the browser with reqwest and fills in the login form.

Deliberate decisions (don't revisit without a reason):
- Account ids are `i64`, not an associated type. The store maps them to its own key type.
- Login, callback and logout errors are plain text or redirects. Only the extractor returns JSON.
- A logout clears the session cookie on every outcome except a CSRF failure (403), even when the store fails (500).
- The session lifetime is fixed, with no sliding renewal.
- The used-state record lives in process memory, so only a single instance is supported.
- The README's "Accepted risks" section lists features that are out of scope on purpose. Don't implement them unless the user asks.

## Open items (from the review before the extraction)

These are not done. Ask the user before starting any of them:
- `#[non_exhaustive]` or a builder for `AuthConfig`. Adding a public field is a breaking change today.
- `examples/` with a minimal app and an in-memory store.
- `#![warn(missing_docs)]` and crate docs (for example `#![doc = include_str!("../README.md")]`).
- `tracing` instead of `log`.
- Pluggable storage for login state, so the library can run on several replicas.
- Repository setup: a `LICENSE` file (Apache-2.0 per `Cargo.toml`), a remote, CI and the `publish` flag.
  - CI needs Docker for the Keycloak test, `NO_PROXY=127.0.0.1,localhost` if it runs behind a proxy, and a secret-scanner
    allowlist for the test keys in `src/tests/*.pem` and `tests/keycloak/realm.json`.

## Security

- This is security-sensitive code. Any change to the flow, the cookies, the CSRF check or the token validation needs a test, and should get an adversarial review.
- Logs contain account ids and `sub` only, never tokens, secrets, cookie values or the CSRF token.
- Never commit a real client secret. Tests use dummy values only: the RSA keys in `src/tests/`, `test-secret` and the
  passwords in `tests/keycloak/realm.json`.
- This repo is public. Commit nothing sensitive: no real names, passwords, secrets, private URLs or hosts, and no personal
  details beyond the author name in the commits.
