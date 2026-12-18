//! Keycloak (OIDC authorization code + PKCE) login with server-side sessions, in the BFF pattern:
//! the SPA never sees tokens, only an http-only session cookie and a CSRF token.
//!
//! The application supplies an [`AuthConfig`] and an [`AuthStore`] and takes [`AuthSession`] as an extractor in its
//! handlers. The web framework is picked by a cargo feature:
//! - `actix` (default): `Authenticator::configure` on the Actix-web 4 `App`.
//! - `axum`: `Authenticator::router` merged into the axum 0.8 `Router`, with the `Authenticator` in the state.
//!
//! See the README for the schema and the limits.

#[cfg(not(any(feature = "actix", feature = "axum")))]
compile_error!("enable a web framework feature: `actix` (default) or `axum`");

// The shared test client in `tests/support` refers to the crate by its public name.
#[cfg(test)]
extern crate self as keycloak_session;

use std::sync::Arc;

mod config;
mod flow;
mod oidc;
mod session;
mod store;
#[cfg(test)]
mod tests;
mod web;

pub use config::{AuthConfig, ClientSecret, ConfigError, Environment, OidcConfig};
#[cfg(any(test, feature = "test-support"))]
pub use session::NewSession;
pub use session::{AuthError, AuthSession, CSRF_HEADER};
pub use store::{AuthStore, StoreError, StoredSession};

use crate::oidc::Oidc;

/// Build it once, outside `HttpServer::new` (Actix) or the router factory: the discovery cache and the used-state record must be shared by all workers.
#[derive(Clone)]
pub struct Authenticator(Arc<Inner>);

struct Inner {
    config: AuthConfig,
    oidc: Oidc,
    store: Arc<dyn AuthStore>,
    session_cookie: String,
    state_cookie: String,
}

impl Authenticator {
    pub fn new(config: AuthConfig, store: Arc<dyn AuthStore>) -> Result<Self, ConfigError> {
        config.validate()?;
        // `__Host-` needs Secure and Path=/, so it is used in prod only.
        let host = match config.environment {
            Environment::Prod => "__Host-",
            Environment::Local => "",
        };
        Ok(Authenticator(Arc::new(Inner {
            oidc: Oidc::new(&config)?,
            store,
            session_cookie: format!("{host}{}-session", config.cookie_prefix),
            state_cookie: format!("{host}{}-oidc", config.cookie_prefix),
            config,
        })))
    }

    /// Fail closed: login works only with the full OIDC config, the redirect URL and the client secret.
    pub fn is_enabled(&self) -> bool {
        self.0.oidc.is_enabled()
    }

    pub fn session_cookie_name(&self) -> &str {
        &self.0.session_cookie
    }

    /// Creates a session for `account_id` with no role or account check. Tests only (feature `test-support`).
    #[cfg(any(test, feature = "test-support"))]
    pub async fn create_session(&self, account_id: i64) -> Result<NewSession, StoreError> {
        flow::start_session(self, account_id, None).await
    }

    pub(crate) fn config(&self) -> &AuthConfig {
        &self.0.config
    }

    pub(crate) fn oidc(&self) -> &Oidc {
        &self.0.oidc
    }

    pub(crate) fn store(&self) -> &dyn AuthStore {
        &*self.0.store
    }

    pub(crate) fn session_ttl(&self) -> chrono::Duration {
        // validated to at most 365 days
        chrono::Duration::from_std(self.0.config.session_ttl).expect("session_ttl fits chrono")
    }

    pub(crate) fn state_cookie_name(&self) -> &str {
        &self.0.state_cookie
    }

    pub(crate) fn state_cookie_path(&self) -> &str {
        match self.0.config.environment {
            Environment::Prod => "/",
            Environment::Local => &self.0.config.route_prefix,
        }
    }

    pub(crate) fn secure_cookies(&self) -> bool {
        self.0.config.environment == Environment::Prod
    }
}
