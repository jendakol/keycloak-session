use std::time::Duration;

use openidconnect::url::Url;
pub use openidconnect::ClientSecret;
use serde::Deserialize;

#[derive(Debug, Deserialize, Clone, Copy, PartialEq, Eq, Default)]
#[serde(rename_all = "lowercase")]
pub enum Environment {
    /// `__Host-` cookies with `Secure`.
    #[default]
    Prod,
    /// Plain cookies over http; with the `dev-login` feature also the debug login.
    Local,
}

/// Keycloak client settings.
#[derive(Debug, Deserialize, Clone)]
pub struct OidcConfig {
    pub issuer: String,
    pub client_id: String,
    /// An empty secret counts as missing.
    #[serde(default)]
    pub client_secret: Option<ClientSecret>,
    /// Defaults to `<public_url><route_prefix>/callback`.
    #[serde(default)]
    pub redirect_url: Option<String>,
    /// The ID token claim (an array of strings) must contain this role.
    pub required_role: String,
    pub roles_claim: String,
}

#[derive(Debug, Clone)]
pub struct AuthConfig {
    /// Cookie names are `__Host-<prefix>-session` and `__Host-<prefix>-oidc` (no `__Host-` in local).
    pub cookie_prefix: String,
    /// Login, callback, logout (and dev-login) live under this path.
    pub route_prefix: String,
    /// Redirect after a successful login.
    pub after_login_path: String,
    /// The SPA login page: login errors go to `<login_path>?error=<code>`, logout ends here.
    pub login_path: String,
    pub environment: Environment,
    /// Public base URL; needed for the default redirect URL and the post-logout redirect.
    pub public_url: Option<String>,
    /// Fixed session lifetime, no sliding renewal.
    pub session_ttl: Duration,
    /// Login is disabled (503) without it.
    pub oidc: Option<OidcConfig>,
}

impl AuthConfig {
    /// Defaults: routes under `/auth`, login page `/login`, redirect to `/` after login, 12 h sessions, prod.
    pub fn new(cookie_prefix: &str) -> Self {
        AuthConfig {
            cookie_prefix: cookie_prefix.to_string(),
            route_prefix: "/auth".to_string(),
            after_login_path: "/".to_string(),
            login_path: "/login".to_string(),
            environment: Environment::Prod,
            public_url: None,
            session_ttl: Duration::from_secs(12 * 3600),
            oidc: None,
        }
    }

    pub(crate) fn validate(&self) -> Result<(), ConfigError> {
        let token_ok = |s: &str| !s.is_empty() && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_');
        if !token_ok(&self.cookie_prefix) {
            return Err(ConfigError::CookiePrefix);
        }
        // These end up in Location headers, route patterns and cookie paths
        let path_ok =
            |p: &str| p.starts_with('/') && !p.starts_with("//") && p.bytes().all(|b| b.is_ascii_alphanumeric() || b"/_.-".contains(&b));
        if !path_ok(&self.route_prefix) || self.route_prefix.len() < 2 || self.route_prefix.ends_with('/') {
            return Err(ConfigError::RoutePrefix);
        }
        if !path_ok(&self.after_login_path) {
            return Err(ConfigError::Path("after_login_path"));
        }
        if !path_ok(&self.login_path) {
            return Err(ConfigError::Path("login_path"));
        }
        if !(MIN_SESSION_TTL..=MAX_SESSION_TTL).contains(&self.session_ttl) {
            return Err(ConfigError::SessionTtl);
        }

        // The raw strings are used later, so no whitespace, query or fragment that `Url::parse` would hide or keep
        let url_ok = |raw: &str| {
            Url::parse(raw).is_ok_and(|u| {
                raw.trim() == raw
                    && u.host().is_some()
                    && u.query().is_none()
                    && u.fragment().is_none()
                    && (u.scheme() == "https" || (u.scheme() == "http" && self.environment == Environment::Local))
            })
        };
        if self.public_url.as_deref().is_some_and(|u| !url_ok(u)) {
            return Err(ConfigError::Url("public_url"));
        }
        if let Some(oidc) = &self.oidc {
            if !url_ok(&oidc.issuer) {
                return Err(ConfigError::Url("oidc.issuer"));
            }
            if oidc.redirect_url.as_deref().is_some_and(|u| !url_ok(u)) {
                return Err(ConfigError::Url("oidc.redirect_url"));
            }
            for (field, value) in [
                ("oidc.client_id", &oidc.client_id),
                ("oidc.required_role", &oidc.required_role),
                ("oidc.roles_claim", &oidc.roles_claim),
            ] {
                if value.trim().is_empty() {
                    return Err(ConfigError::Empty(field));
                }
            }
        }
        Ok(())
    }
}

const MIN_SESSION_TTL: Duration = Duration::from_secs(60);
const MAX_SESSION_TTL: Duration = Duration::from_secs(365 * 24 * 3600);

#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum ConfigError {
    /// `cookie_prefix` must be non-empty `[A-Za-z0-9_-]`.
    #[error("invalid auth config: cookie_prefix must be non-empty [A-Za-z0-9_-]")]
    CookiePrefix,
    /// `route_prefix` must be an absolute path without a trailing slash.
    #[error("invalid auth config: route_prefix must be an absolute path without a trailing slash")]
    RoutePrefix,
    /// The named field (`after_login_path` or `login_path`) is not a local absolute path.
    #[error("invalid auth config: {0} must be a local absolute path")]
    Path(&'static str),
    /// `session_ttl` must be between 1 minute and 365 days.
    #[error("invalid auth config: session_ttl must be between 1 minute and 365 days")]
    SessionTtl,
    /// The named field (`public_url`, `oidc.issuer` or `oidc.redirect_url`) is not an absolute https URL without a query
    /// or fragment (http is allowed in local).
    #[error("invalid auth config: {0} must be an absolute https URL without a query or fragment (http only in local)")]
    Url(&'static str),
    /// The named field (`oidc.client_id`, `oidc.required_role` or `oidc.roles_claim`) is empty.
    #[error("invalid auth config: {0} must be non-empty")]
    Empty(&'static str),
    /// The OIDC HTTP client could not be built.
    #[error("invalid auth config: could not build the OIDC HTTP client")]
    HttpClient(#[source] reqwest::Error),
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_are_valid() {
        assert!(AuthConfig::new("app").validate().is_ok());
    }

    #[test]
    fn invalid_values_are_rejected() {
        let check = |f: fn(&mut AuthConfig)| {
            let mut c = AuthConfig::new("app");
            f(&mut c);
            c.validate().unwrap_err()
        };
        let prefix = |e| matches!(e, ConfigError::CookiePrefix);
        let route = |e| matches!(e, ConfigError::RoutePrefix);
        let path = |field: &str, e| matches!(e, ConfigError::Path(f) if f == field);
        let ttl = |e| matches!(e, ConfigError::SessionTtl);
        assert!(prefix(check(|c| c.cookie_prefix = String::new())));
        assert!(prefix(check(|c| c.cookie_prefix = "a;b".into())));
        assert!(route(check(|c| c.route_prefix = "/".into())));
        assert!(route(check(|c| c.route_prefix = "/auth/".into())));
        assert!(route(check(|c| c.route_prefix = "auth".into())));
        assert!(route(check(|c| c.route_prefix = "/{x}".into())));
        assert!(route(check(|c| c.route_prefix = "/auth;Domain=evil".into())));
        assert!(path("login_path", check(|c| c.login_path = "//evil.example".into())));
        assert!(path(
            "after_login_path",
            check(|c| c.after_login_path = "https://evil.example".into())
        ));
        assert!(path("login_path", check(|c| c.login_path = "/\\evil.example".into())));
        assert!(path("login_path", check(|c| c.login_path = "/\t/evil.example".into())));
        assert!(path("after_login_path", check(|c| c.after_login_path = "/%2F%2Fevil".into())));
        assert!(ttl(check(|c| c.session_ttl = Duration::from_secs(59))));
        assert!(ttl(check(|c| c.session_ttl = MAX_SESSION_TTL + Duration::from_secs(1))));
    }

    fn oidc() -> OidcConfig {
        OidcConfig {
            issuer: "https://idp.example/realms/r".into(),
            client_id: "app".into(),
            client_secret: None,
            redirect_url: None,
            required_role: "app-user".into(),
            roles_claim: "roles".into(),
        }
    }

    #[test]
    fn oidc_settings_are_validated() {
        let check = |env: Environment, public_url: Option<&str>, f: fn(&mut OidcConfig)| {
            let mut o = oidc();
            f(&mut o);
            AuthConfig {
                environment: env,
                public_url: public_url.map(Into::into),
                oidc: Some(o),
                ..AuthConfig::new("app")
            }
            .validate()
        };
        let url = |field: &str, r: Result<(), ConfigError>| matches!(r, Err(ConfigError::Url(f)) if f == field);
        let empty = |field: &str, r: Result<(), ConfigError>| matches!(r, Err(ConfigError::Empty(f)) if f == field);
        let prod = Environment::Prod;

        assert!(check(prod, Some("https://app.example"), |_| {}).is_ok());
        assert!(check(Environment::Local, Some("http://localhost:8080"), |o| o.issuer =
            "http://localhost:8180/realms/r".into())
        .is_ok());

        assert!(url("public_url", check(prod, Some("http://app.example"), |_| {})));
        assert!(url("public_url", check(prod, Some("app.example"), |_| {})));
        assert!(url(
            "oidc.issuer",
            check(prod, None, |o| o.issuer = "http://idp.example/realms/r".into())
        ));
        assert!(url("oidc.issuer", check(prod, None, |o| o.issuer = "idp.example".into())));
        assert!(url("oidc.issuer", check(prod, None, |o| o.issuer = String::new())));
        assert!(url(
            "oidc.redirect_url",
            check(prod, None, |o| o.redirect_url = Some("/auth/callback".into()))
        ));
        assert!(url(
            "oidc.redirect_url",
            check(prod, None, |o| o.redirect_url = Some("http://app.example/cb".into()))
        ));
        assert!(url(
            "oidc.issuer",
            check(Environment::Local, None, |o| o.issuer = "ftp://idp.example".into())
        ));
        assert!(url(
            "oidc.issuer",
            check(prod, None, |o| o.issuer = " https://idp.example/realms/r".into())
        ));
        assert!(url("public_url", check(prod, Some("https://app.example "), |_| {})));
        assert!(url("public_url", check(prod, Some("https://app.example#x"), |_| {})));
        assert!(url("public_url", check(prod, Some("https://app.example?x=1"), |_| {})));

        assert!(empty("oidc.client_id", check(prod, None, |o| o.client_id = String::new())));
        assert!(empty("oidc.required_role", check(prod, None, |o| o.required_role = " ".into())));
        assert!(empty("oidc.roles_claim", check(prod, None, |o| o.roles_claim = String::new())));
    }

    #[test]
    fn error_messages() {
        assert_eq!(
            ConfigError::SessionTtl.to_string(),
            "invalid auth config: session_ttl must be between 1 minute and 365 days"
        );
        assert_eq!(
            ConfigError::Empty("oidc.client_id").to_string(),
            "invalid auth config: oidc.client_id must be non-empty"
        );
    }
}
