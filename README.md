# keycloak-session

Keycloak (OIDC) login with server-side sessions for Actix-web 4 or axum 0.8, in the BFF pattern. The server runs the authorization
code flow with PKCE. The SPA gets only an http-only session cookie and a CSRF token; OIDC tokens stay on the server.
The one exception is the logout redirect to Keycloak, which carries the ID token as `id_token_hint` in its URL, as
RP-initiated logout requires.

## Installation

The crate is not on crates.io; depend on it through git and pin a tag or a revision:

```toml
# Actix-web (default)
keycloak-session = { git = "<repository URL>", tag = "v0.1.0" }
```

```toml
# axum
keycloak-session = { git = "<repository URL>", tag = "v0.1.0", default-features = false, features = ["axum"] }
```

The web framework is a cargo feature (see Features); the login logic is shared and only the thin adapter differs.

## Usage

What you get:

- `GET <prefix>/login` redirects to Keycloak; it returns 503 when OIDC is not fully configured.
  - The optional `?return_url=<local path>` sets where the callback sends the user instead of `after_login_path`. Only an
    absolute path on your own origin is accepted (no scheme, no `//host`, no backslash, at most 512 bytes); anything else
    is ignored. It travels in the signed state cookie.
- `GET <prefix>/callback`:
  - checks the signed state cookie, the state, PKCE, the nonce and the RS256 ID token (issuer and audience);
  - requires the role;
  - JIT-creates the account;
  - starts the session and redirects to `after_login_path`.
  - Any failure redirects to `<login_path>?error=denied|failed`.
  - Only a callback carrying the state of the login in flight ends it. Any other one (a forged link) answers
    `?error=failed` and leaves the state cookie alone, so the real callback still works.
- `POST <prefix>/logout` takes the CSRF token in the `X-CSRF-Token` header or the `csrf_token` form field.
  - It deletes the session and redirects to Keycloak's end-session endpoint, or to `login_path` as a fallback.
  - It clears the cookie on every outcome except a CSRF failure (403).
  - When the store fails to look up or delete the session, it answers 500 instead of redirecting, because the session
    may still be alive.
- `GET <prefix>/dev-login?account=<id>` logs in without Keycloak. It needs the crate feature `dev-login` **and** `Environment::Local`. Never enable the feature in release builds.
- The `AuthSession` extractor (`account_id`, `csrf_token`):
  - 401 `{"code":"unauthenticated"}` without a valid session;
  - 403 `{"code":"csrf_invalid"}` when an unsafe method lacks a matching `X-CSRF-Token`;
  - 500 `{"code":"internal_error"}` when the store fails, so an outage does not look like a logout.

What you provide:

- `AuthConfig`, built with `AuthConfig::new("<cookie prefix>")` with the remaining fields set. The library reads no
  env variables: resolve the client secret yourself and put it into `OidcConfig::client_secret` (an empty one counts
  as missing). `OidcConfig` implements `Deserialize`, so it can come straight from your config file.
  - `Authenticator::new` validates it: `public_url`, `issuer` and `redirect_url` must be absolute https URLs without a
    query or fragment (http is allowed in `Environment::Local`), and `client_id`, `required_role` and `roles_claim` must be non-empty.
    The `ConfigError` names the offending field.
- An `AuthStore` implementation (`async_trait`, shared as `Arc<dyn AuthStore>`).
  - Account ids are `i64` on purpose; map them to your key type in the store.
  - Errors convert into `StoreError` with `?`; its `Display` prints the whole source chain, and the library logs it.
    Make sure your errors never contain bound values: some drivers echo the failing row, which would put the CSRF
    token or the ID token into the logs.
  - `account_exists` is needed only by the dev-login; the default refuses every account.
- Your own "who am I" endpoint, which returns `csrf_token` to the SPA (send it with `Cache-Control: no-store`).

Config and store are the same for both frameworks:

```rust
use keycloak_session::{AuthConfig, AuthSession, Authenticator, ClientSecret, OidcConfig};

let config = AuthConfig {
    public_url: Some("https://app.example.com".into()),
    oidc: Some(OidcConfig {
        issuer: "https://sso.example.com/realms/my-realm".into(),
        client_id: "my-app".into(),
        client_secret: Some(ClientSecret::new(client_secret)),
        redirect_url: None, // <public_url>/auth/callback
        required_role: "my-app-user".into(),
        roles_claim: "roles".into(),
    }),
    ..AuthConfig::new("my-app")
};
let auth = Authenticator::new(config, Arc::new(store))?; // once, outside HttpServer::new
```

Actix-web (feature `actix`):

```rust
HttpServer::new(move || {
    let auth = auth.clone();
    App::new()
        .configure(|cfg| auth.configure(cfg)) // on the App, not inside a scope
        .route("/api/me", web::get().to(me))
})

async fn me(session: AuthSession) -> HttpResponse {
    HttpResponse::Ok()
        .insert_header((header::CACHE_CONTROL, "no-store"))
        .json(json!({ "account_id": session.account_id, "csrf_token": session.csrf_token }))
}
```

axum (feature `axum`): merge `auth.router()` into your router and make the `Authenticator` available from the state
with `FromRef` (using it as the state itself works too). The `AuthSession` extractor reads it from there, so use
the same `Authenticator` instance for the router and the state. Merge the router at the top level, not with
`nest()`: a nested path would break the configured `redirect_url` and the state cookie path. The example's `Json`
needs your own axum `json` feature; the library enables only `query`.

```rust
#[derive(Clone)]
struct AppState {
    auth: Authenticator,
}

impl FromRef<AppState> for Authenticator {
    fn from_ref(state: &AppState) -> Authenticator {
        state.auth.clone()
    }
}

let app: Router = Router::new()
    .route("/api/me", get(me))
    .merge(auth.router())
    .with_state(AppState { auth });

async fn me(session: AuthSession) -> impl IntoResponse {
    ([(header::CACHE_CONTROL, "no-store")], Json(json!({ "account_id": session.account_id, "csrf_token": session.csrf_token })))
}
```

Differences between the adapters:
- Actix guards the routes by method, so a `POST /auth/login` falls through to your later services (e.g. an SPA
  fallback). axum answers 405 for a wrong method on these paths, `HEAD` included.
- Without `Authenticator::configure`, the Actix extractor fails closed with 500. With axum, a state without
  `Authenticator` does not compile.

The SPA sends the token back in the `X-CSRF-Token` header on every unsafe request (POST, PUT, PATCH, DELETE),
including the logout. A plain HTML form can use a hidden `csrf_token` field for the logout instead.

The library logs through the `log` crate.

## Features

| feature | |
|---|---|
| `actix` (default) | Actix-web 4: `Authenticator::configure` and the `AuthSession` extractor. |
| `axum` | axum 0.8: `Authenticator::router` and the `AuthSession` extractor. Use `default-features = false`. |
| `dev-login` | `GET <prefix>/dev-login`; also needs `Environment::Local`. Never in release builds. |
| `test-support` | `Authenticator::create_session(account_id)` mints a session with no checks. Enable it from `[dev-dependencies]` only. |

At least one of `actix` and `axum` is required (both together are fine).

Login, callback and logout errors are plain text or redirects; only the extractor returns JSON.

## Cookies

| | prod | local |
|---|---|---|
| session | `__Host-<prefix>-session`, Secure, Path=/ | `<prefix>-session`, Path=/ |
| login state | `__Host-<prefix>-oidc`, Secure, Path=/ | `<prefix>-oidc`, Path=`<route_prefix>` |

All cookies are HttpOnly with SameSite=Lax.

## Store schema

The store keeps:

- **accounts:** `external_id`, the OIDC `sub` (unique). `preferred_username` is informational only; never look accounts up by it.
- **sessions:** `id_hash` holds the sha256 hex of the cookie value (64 chars), alongside `account_id`, `csrf_token` (64 hex chars), `id_token` (nullable text, used as the logout hint) and `expires_at`.

`find_valid_session` must not return expired sessions; the library checks the expiry again anyway. `create_session` is a good place to purge expired rows.

Example for Postgres:

```sql
CREATE TABLE accounts (
    id          BIGSERIAL PRIMARY KEY,
    username    VARCHAR(255) NOT NULL,
    external_id VARCHAR(255) NOT NULL UNIQUE
);
CREATE TABLE sessions (
    id_hash    CHAR(64) PRIMARY KEY,
    account_id BIGINT NOT NULL REFERENCES accounts (id) ON DELETE CASCADE,
    csrf_token CHAR(64) NOT NULL,
    id_token   TEXT,
    expires_at TIMESTAMPTZ NOT NULL
);
CREATE INDEX sessions_expires_at ON sessions (expires_at);
```

## Keycloak

- Use a confidential client with the standard flow. Set the redirect URI to `<public_url><route_prefix>/callback` (or `OidcConfig::redirect_url`) and the post-logout redirect URI to `<public_url><login_path>`.
- Put the roles into the ID token as a top-level array claim named by `roles_claim`. Nested claims such as Keycloak's
  default `realm_access.roles` are not read, so add a "User Realm Role" (or "User Client Role") mapper with that token
  claim name, multivalued, "Add to ID token" on. The required role is the only gate:
  - keep registration off;
  - don't put the role into the default roles;
  - prefer a dedicated realm over `master`.
- A realm move changes `iss`/`sub`, so the stored `external_id`s must be rewritten first.
- `tests/keycloak/realm.json` is a working minimal realm (client, role mapper, one user with and one without the role).

## Testing your app

With the `test-support` feature, `Authenticator::create_session(account_id)` creates a session without Keycloak. Send
its `id` in the cookie named by `Authenticator::session_cookie_name()` and its `csrf_token` in `X-CSRF-Token`.

## Limits

- **Single instance.** The used-state record and the state cookie key live in process memory. With several replicas, a callback can land on an instance that cannot verify the state, so the login fails. A restart also drops logins that are in flight.
- Sessions have a fixed lifetime (`session_ttl`, 1 minute to 365 days) with no sliding renewal.
- Only RS256 ID tokens are accepted.

## Accepted risks

Deliberately out of scope for small single-operator deployments:

- **Removing the role or the Keycloak user does not end running sessions.** The role is checked at login only, so access lasts until `expires_at`. To cut someone off at once, delete their sessions in the store, e.g. `DELETE FROM sessions WHERE account_id = …`.
- No list of active sessions and no "log out everywhere"; logout ends the current session only.
- No user-visible login audit; logins are `info` log lines with the account id and `sub`.
- A logout without a valid session (already expired, cookie gone) skips Keycloak's end-session, so the Keycloak SSO session stays and the next login may not ask for a password. The library does not send `prompt=login`.
- Login errors are coarse: `?error=denied` (missing role) or `?error=failed` (anything else, including a restart during the login).

## Development

- `cargo test` runs the unit tests, the HTTP tests and the full login against a mock IdP;
  `cargo test --features dev-login` adds the dev-login tests.
- `cargo test --test keycloak -- --ignored` runs the login and logout against a real Keycloak started by
  testcontainers. It needs Docker.
- The RSA keys in `src/tests/`, the client secret and the passwords in `tests/keycloak/realm.json` are test-only.
