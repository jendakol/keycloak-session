//! Keycloak OIDC (authorization code + PKCE) on the server side; the SPA never sees tokens.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use base64::Engine;
use hmac::{Hmac, Mac};
use log::{debug, info, warn};
use openidconnect::core::{CoreAuthenticationFlow, CoreClient, CoreJwsSigningAlgorithm};
use openidconnect::url::Url;
use openidconnect::{
    reqwest, AuthorizationCode, ClaimsVerificationError, ClientId, ClientSecret, CsrfToken, EndpointMaybeSet, EndpointNotSet, EndpointSet,
    IssuerUrl, Nonce, PkceCodeChallenge, PkceCodeVerifier, ProviderMetadataWithLogout, RedirectUrl, TokenResponse,
};
use rand::RngCore;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

use crate::config::{AuthConfig, ConfigError, OidcConfig};

pub(crate) const STATE_COOKIE_TTL: Duration = Duration::from_secs(600);

const METADATA_TTL: Duration = Duration::from_secs(3600);
const METADATA_FORCE_REFRESH_MIN_AGE: Duration = Duration::from_secs(10);
const DISCOVERY_BACKOFF: Duration = Duration::from_secs(5);
const MAX_USED_STATES: usize = 10_000;
const STATE_COOKIE_SKEW_SECS: u64 = 60;

type Client = CoreClient<EndpointSet, EndpointNotSet, EndpointNotSet, EndpointNotSet, EndpointMaybeSet, EndpointMaybeSet>;

/// Failure reasons of the login callback; `code` goes to `{login_path}?error=`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum LoginError {
    Denied,
    Failed,
}

impl LoginError {
    pub(crate) fn code(self) -> &'static str {
        match self {
            LoginError::Denied => "denied",
            LoginError::Failed => "failed",
        }
    }
}

pub(crate) struct VerifiedLogin {
    pub(crate) sub: String,
    pub(crate) preferred_username: Option<String>,
    pub(crate) id_token: String,
}

pub(crate) struct AuthorizeRedirect {
    pub(crate) url: Url,
    /// `state.nonce.verifier.issued[.return_to]` for the short-lived cookie (all url-safe base64, no dots inside).
    pub(crate) cookie_value: String,
}

/// The verified content of the state cookie.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct StateParts {
    pub(crate) state: String,
    pub(crate) nonce: String,
    pub(crate) verifier: String,
    /// Where to send the user after the login; already sanitized when it was stored.
    pub(crate) return_to: Option<String>,
}

#[derive(Default)]
struct MetadataCache {
    metadata: Option<(Instant, Arc<ProviderMetadataWithLogout>)>,
    last_failure: Option<Instant>,
}

pub(crate) struct Oidc {
    config: Option<OidcConfig>,
    secret: Option<ClientSecret>,
    redirect_url: Option<String>,
    post_logout_url: Option<String>,
    http: reqwest::Client,
    // Held during discovery, which makes it single-flight.
    metadata: tokio::sync::Mutex<MetadataCache>,
    used_states: Mutex<HashMap<String, Instant>>,
    // Random per process: in-flight logins do not survive a restart
    cookie_key: [u8; 32],
}

impl Oidc {
    pub(crate) fn new(config: &AuthConfig) -> Result<Self, ConfigError> {
        let secret = config
            .oidc
            .as_ref()
            .and_then(|o| o.client_secret.clone())
            .filter(|s| !s.secret().is_empty());
        let public_url = config.public_url.as_ref().map(|u| u.trim_end_matches('/').to_string());
        let redirect_url = config
            .oidc
            .as_ref()
            .and_then(|o| o.redirect_url.clone())
            .or_else(|| public_url.as_ref().map(|u| format!("{}{}/callback", u, config.route_prefix)));

        let oidc = Oidc {
            config: config.oidc.clone(),
            secret,
            redirect_url,
            post_logout_url: public_url.map(|u| format!("{}{}", u, config.login_path)),
            http: reqwest::ClientBuilder::new()
                .redirect(reqwest::redirect::Policy::none())
                .timeout(Duration::from_secs(10))
                .build()
                .map_err(ConfigError::HttpClient)?,
            metadata: Default::default(),
            used_states: Default::default(),
            cookie_key: {
                let mut key = [0u8; 32];
                rand::thread_rng().fill_bytes(&mut key);
                key
            },
        };

        if !oidc.is_enabled() {
            warn!(
                "OIDC is not configured (config, redirect URL or client secret missing), {}/login will return 503",
                config.route_prefix
            );
        }

        Ok(oidc)
    }

    /// Fail closed: login works only with the full config and the secret.
    pub(crate) fn is_enabled(&self) -> bool {
        self.config.is_some() && self.secret.is_some() && self.redirect_url.is_some()
    }

    pub(crate) fn sign(&self, value: &str) -> String {
        sign_value(&self.cookie_key, value)
    }

    /// Verifies the state cookie (signature and age) and returns its content.
    pub(crate) fn open_state_cookie(&self, signed: &str) -> Option<StateParts> {
        open_state_cookie(&self.cookie_key, signed, unix_now())
    }

    async fn metadata(&self, force: bool) -> Result<Arc<ProviderMetadataWithLogout>, LoginError> {
        let config = self.config.as_ref().ok_or(LoginError::Failed)?;
        let mut cache = self.metadata.lock().await;

        if let Some((fetched, metadata)) = &cache.metadata {
            let age = fetched.elapsed();
            if (!force && age < METADATA_TTL) || (force && age < METADATA_FORCE_REFRESH_MIN_AGE) {
                return Ok(metadata.clone());
            }
        }
        if cache.last_failure.is_some_and(|t| t.elapsed() < DISCOVERY_BACKOFF) {
            return cache.metadata.as_ref().map(|(_, m)| m.clone()).ok_or(LoginError::Failed);
        }

        let issuer = IssuerUrl::new(config.issuer.clone()).map_err(|_| LoginError::Failed)?;
        match ProviderMetadataWithLogout::discover_async(issuer, &self.http).await {
            Ok(metadata) => {
                let metadata = Arc::new(metadata);
                cache.metadata = Some((Instant::now(), metadata.clone()));
                cache.last_failure = None;
                Ok(metadata)
            }
            Err(e) => {
                warn!("OIDC discovery failed: {}", e);
                cache.last_failure = Some(Instant::now());
                // Stale metadata is better than none
                cache.metadata.as_ref().map(|(_, m)| m.clone()).ok_or(LoginError::Failed)
            }
        }
    }

    fn client(&self, metadata: &ProviderMetadataWithLogout) -> Result<Client, LoginError> {
        let config = self.config.as_ref().ok_or(LoginError::Failed)?;
        let redirect = RedirectUrl::new(self.redirect_url.clone().ok_or(LoginError::Failed)?).map_err(|_| LoginError::Failed)?;

        Ok(
            CoreClient::from_provider_metadata(metadata.clone(), ClientId::new(config.client_id.clone()), self.secret.clone())
                .set_redirect_uri(redirect),
        )
    }

    /// `return_to` must already be sanitized with [`sanitize_return_to`].
    pub(crate) async fn authorize(&self, return_to: Option<&str>) -> Result<AuthorizeRedirect, LoginError> {
        let metadata = self.metadata(false).await?;
        let client = self.client(&metadata)?;
        let (challenge, verifier) = PkceCodeChallenge::new_random_sha256();

        let (url, state, nonce) = client
            .authorize_url(CoreAuthenticationFlow::AuthorizationCode, CsrfToken::new_random, Nonce::new_random)
            .set_pkce_challenge(challenge)
            .url();

        let mut cookie_value = format!("{}.{}.{}.{}", state.secret(), nonce.secret(), verifier.secret(), unix_now());
        if let Some(target) = return_to {
            cookie_value.push('.');
            cookie_value.push_str(&base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(target));
        }
        Ok(AuthorizeRedirect { url, cookie_value })
    }

    /// Marks the state as used; false if it was seen already.
    pub(crate) fn consume_state(&self, state: &str) -> bool {
        let mut used = self.used_states.lock().unwrap_or_else(|e| e.into_inner());
        insert_bounded(&mut used, state, Instant::now(), MAX_USED_STATES)
    }

    /// Exchanges the code, verifies the ID token (RS256 only, issuer, audience, nonce) and the required role.
    pub(crate) async fn finish_login(&self, code: String, pkce_verifier: String, nonce: String) -> Result<VerifiedLogin, LoginError> {
        let config = self.config.as_ref().ok_or(LoginError::Failed)?;
        let metadata = self.metadata(false).await?;
        let client = self.client(&metadata)?;

        let response = client
            .exchange_code(AuthorizationCode::new(code))
            .map_err(|e| warn!("OIDC token endpoint is not available: {}", e))
            .map_err(|_| LoginError::Failed)?
            .set_pkce_verifier(PkceCodeVerifier::new(pkce_verifier))
            .request_async(&self.http)
            .await
            .map_err(|e| warn!("OIDC code exchange failed: {}", e))
            .map_err(|_| LoginError::Failed)?;

        let id_token = response.id_token().ok_or(LoginError::Failed)?;
        let nonce = Nonce::new(nonce);

        let verify = |client: &Client| {
            let verifier = client
                .id_token_verifier()
                .set_allowed_algs([CoreJwsSigningAlgorithm::RsaSsaPkcs1V15Sha256]);
            id_token.claims(&verifier, &nonce).map(|c| c.subject().to_string())
        };

        let sub = match verify(&client) {
            Ok(sub) => sub,
            Err(ClaimsVerificationError::SignatureVerification(_)) => {
                // Keys might have rotated
                debug!("ID token signature check failed, refreshing JWKS");
                let client = self.client(&*self.metadata(true).await?)?;
                verify(&client)
                    .map_err(|e| warn!("ID token verification failed: {}", e))
                    .map_err(|_| LoginError::Failed)?
            }
            Err(e) => {
                warn!("ID token verification failed: {}", e);
                return Err(LoginError::Failed);
            }
        };

        // The token is verified above, so its payload can be trusted
        let raw = id_token.to_string();
        let payload = decode_payload(&raw).ok_or(LoginError::Failed)?;
        if !has_required_role(&payload, &config.roles_claim, &config.required_role) {
            info!("Login denied for sub {}: missing role {}", sub, config.required_role);
            return Err(LoginError::Denied);
        }

        let preferred_username = preferred_username(&payload);
        Ok(VerifiedLogin {
            sub,
            preferred_username,
            id_token: raw,
        })
    }

    /// Keycloak end-session URL; None when OIDC is unavailable, so the caller falls back to a local redirect.
    pub(crate) async fn end_session_url(&self, id_token: Option<&str>) -> Option<Url> {
        let config = self.config.as_ref()?;
        let metadata = self.metadata(false).await.ok()?;
        let mut url = metadata.additional_metadata().end_session_endpoint.as_ref()?.url().clone();

        {
            let mut query = url.query_pairs_mut();
            if let Some(token) = id_token {
                query.append_pair("id_token_hint", token);
            }
            query.append_pair("client_id", &config.client_id);
            if let Some(target) = &self.post_logout_url {
                query.append_pair("post_logout_redirect_uri", target);
            }
        }
        Some(url)
    }
}

/// Inserts a fresh key; false for a duplicate. Expired entries go first, then the oldest at the cap.
fn insert_bounded(used: &mut HashMap<String, Instant>, key: &str, now: Instant, cap: usize) -> bool {
    used.retain(|_, t| now.saturating_duration_since(*t) < STATE_COOKIE_TTL);
    if used.contains_key(key) {
        return false;
    }
    while used.len() >= cap {
        let Some(oldest) = used.iter().min_by_key(|(_, t)| **t).map(|(k, _)| k.clone()) else {
            break;
        };
        used.remove(&oldest);
    }
    used.insert(key.to_string(), now);
    true
}

fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

const MAX_RETURN_TO_LEN: usize = 512;

/// Only a same-origin absolute path is accepted (no scheme, no `//host`, no backslash or control characters);
/// anything else yields None, so the caller falls back to `after_login_path`.
pub(crate) fn sanitize_return_to(raw: &str) -> Option<String> {
    let lower = raw.to_ascii_lowercase();
    let ok = raw.len() <= MAX_RETURN_TO_LEN
        && raw.starts_with('/')
        && !raw.starts_with("//")
        && !raw.chars().any(|c| c.is_control() || c == '\\')
        && !lower.starts_with("/%5c")
        && !lower.starts_with("/%2f");
    ok.then(|| raw.to_string())
}

/// Checks the signature, then the signed `state.nonce.verifier.issued_at[.return_to]` timestamp.
fn open_state_cookie(key: &[u8], signed: &str, now: u64) -> Option<StateParts> {
    let value = verify_value(key, signed)?;
    let mut parts = value.split('.');
    let (state, nonce, verifier, issued) = (parts.next()?, parts.next()?, parts.next()?, parts.next()?);
    let return_to = match parts.next() {
        None => None,
        Some(encoded) => {
            let decoded = base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(encoded).ok()?;
            Some(sanitize_return_to(std::str::from_utf8(&decoded).ok()?)?)
        }
    };
    if parts.next().is_some() {
        return None;
    }

    let issued: u64 = issued.parse().ok()?;
    let fresh = issued <= now.saturating_add(STATE_COOKIE_SKEW_SECS) && now.saturating_sub(issued) <= STATE_COOKIE_TTL.as_secs();
    fresh.then(|| StateParts {
        state: state.to_string(),
        nonce: nonce.to_string(),
        verifier: verifier.to_string(),
        return_to,
    })
}

/// `value.hex(hmac_sha256(value))`
fn sign_value(key: &[u8], value: &str) -> String {
    let mut mac = Hmac::<Sha256>::new_from_slice(key).expect("HMAC accepts any key length");
    mac.update(value.as_bytes());
    format!("{}.{}", value, hex::encode(mac.finalize().into_bytes()))
}

fn verify_value(key: &[u8], signed: &str) -> Option<String> {
    let (value, signature) = signed.rsplit_once('.')?;
    let signature = hex::decode(signature).ok()?;
    let mut mac = Hmac::<Sha256>::new_from_slice(key).expect("HMAC accepts any key length");
    mac.update(value.as_bytes());
    mac.verify_slice(&signature).ok()?;
    Some(value.to_string())
}

fn decode_payload(jwt: &str) -> Option<serde_json::Value> {
    let payload = jwt.split('.').nth(1)?;
    let bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(payload).ok()?;
    serde_json::from_slice(&bytes).ok()
}

/// The trimmed `preferred_username`; None when missing, not a string or empty.
pub(crate) fn preferred_username(claims: &serde_json::Value) -> Option<String> {
    let name = claims.get("preferred_username")?.as_str()?.trim();
    (!name.is_empty()).then(|| name.to_string())
}

/// The claim must be an array containing the exact role string.
pub(crate) fn has_required_role(claims: &serde_json::Value, claim: &str, role: &str) -> bool {
    claims
        .get(claim)
        .and_then(|v| v.as_array())
        .is_some_and(|roles| roles.iter().any(|r| r.as_str() == Some(role)))
}

/// Constant-time comparison; empty values never match.
pub(crate) fn csrf_matches(expected: &str, got: Option<&str>) -> bool {
    match got {
        Some(got) if !expected.is_empty() && !got.is_empty() => expected.as_bytes().ct_eq(got.as_bytes()).into(),
        _ => false,
    }
}

pub(crate) fn random_token() -> String {
    let mut bytes = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut bytes);
    hex::encode(bytes)
}

pub(crate) fn hash_session_id(id: &str) -> String {
    hex::encode(Sha256::digest(id.as_bytes()))
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn preferred_username_claim() {
        let get = |v: serde_json::Value| preferred_username(&json!({ "preferred_username": v }));
        assert_eq!(get(json!(" alice ")), Some("alice".to_string()));
        assert_eq!(preferred_username(&json!({})), None);
        assert_eq!(get(json!("")), None);
        assert_eq!(get(json!("  ")), None);
        assert_eq!(get(json!(42)), None);
        assert_eq!(get(json!("novak😀")), Some("novak😀".to_string()));
    }

    #[test]
    fn role_present_in_array() {
        assert!(has_required_role(&json!({"roles": ["a", "app-user"]}), "roles", "app-user"));
    }

    #[test]
    fn role_missing_claim() {
        assert!(!has_required_role(&json!({"other": ["app-user"]}), "roles", "app-user"));
    }

    #[test]
    fn role_claim_is_string_not_array() {
        assert!(!has_required_role(&json!({"roles": "app-user"}), "roles", "app-user"));
    }

    #[test]
    fn role_other_role_or_substring() {
        assert!(!has_required_role(
            &json!({"roles": ["admin", "app-user-admin"]}),
            "roles",
            "app-user"
        ));
    }

    #[test]
    fn csrf_equal() {
        assert!(csrf_matches("abc", Some("abc")));
    }

    #[test]
    fn csrf_different() {
        assert!(!csrf_matches("abc", Some("abd")));
        assert!(!csrf_matches("abc", Some("abcd")));
    }

    #[test]
    fn csrf_none_and_empty() {
        assert!(!csrf_matches("abc", None));
        assert!(!csrf_matches("abc", Some("")));
        assert!(!csrf_matches("", Some("")));
        assert!(!csrf_matches("", None));
    }

    #[test]
    fn signed_value_roundtrip() {
        let signed = sign_value(b"key", "a.b.c");
        assert_eq!(verify_value(b"key", &signed).as_deref(), Some("a.b.c"));
    }

    #[test]
    fn signed_value_tampered() {
        let signed = sign_value(b"key", "a.b.c");
        assert!(verify_value(b"key", &signed.replacen("a.b", "x.b", 1)).is_none());
        assert!(verify_value(b"key", &format!("{}0", signed)).is_none());
        assert!(verify_value(b"key", "a.b.c").is_none());
        assert!(verify_value(b"key", "").is_none());
    }

    #[test]
    fn signed_value_wrong_key() {
        assert!(verify_value(b"other", &sign_value(b"key", "a.b.c")).is_none());
    }

    #[test]
    fn states_are_evicted_at_cap_not_refused() {
        let mut used = HashMap::new();
        let start = Instant::now();
        for i in 0..5 {
            assert!(insert_bounded(&mut used, &format!("s{}", i), start + Duration::from_millis(i), 3));
        }
        assert_eq!(used.len(), 3);
        assert!(!used.contains_key("s0") && !used.contains_key("s1"));
        assert!(used.contains_key("s4"));
        assert!(!insert_bounded(&mut used, "s4", start + Duration::from_millis(9), 3));
    }

    #[test]
    fn state_cookie_fresh_is_accepted() {
        let signed = sign_value(b"key", "s.n.v.1000");
        let expected = StateParts {
            state: "s".into(),
            nonce: "n".into(),
            verifier: "v".into(),
            return_to: None,
        };
        assert_eq!(open_state_cookie(b"key", &signed, 1000), Some(expected));
        assert_eq!(
            open_state_cookie(b"key", &signed, 1000 + STATE_COOKIE_TTL.as_secs()).map(|p| p.state),
            Some("s".into())
        );
        assert_eq!(
            open_state_cookie(b"key", &signed, 1000 - STATE_COOKIE_SKEW_SECS).map(|p| p.state),
            Some("s".into())
        );
    }

    #[test]
    fn state_cookie_carries_the_return_target() {
        let encoded = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode("/recipes?a=1");
        let signed = sign_value(b"key", &format!("s.n.v.1000.{encoded}"));
        assert_eq!(
            open_state_cookie(b"key", &signed, 1000).and_then(|p| p.return_to),
            Some("/recipes?a=1".into())
        );
        // a signed but unsafe or malformed target invalidates the cookie
        let evil = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode("//evil.example");
        assert!(open_state_cookie(b"key", &sign_value(b"key", &format!("s.n.v.1000.{evil}")), 1000).is_none());
        assert!(open_state_cookie(b"key", &sign_value(b"key", "s.n.v.1000.!!"), 1000).is_none());
    }

    #[test]
    fn return_target_must_be_a_local_path() {
        for ok in ["/", "/recipes", "/r/abc?x=1#y"] {
            assert_eq!(sanitize_return_to(ok).as_deref(), Some(ok));
        }
        for bad in [
            "",
            "recipes",
            "//evil.example",
            "/\\evil",
            "/%5Cevil",
            "/%2f/evil",
            "https://evil.example",
            "/a\nb",
            "/a\u{7}",
        ] {
            assert!(sanitize_return_to(bad).is_none(), "{bad:?}");
        }
        assert!(sanitize_return_to(&format!("/{}", "a".repeat(MAX_RETURN_TO_LEN))).is_none());
    }

    #[test]
    fn state_cookie_expired_is_rejected() {
        let signed = sign_value(b"key", "s.n.v.1000");
        assert!(open_state_cookie(b"key", &signed, 1000 + STATE_COOKIE_TTL.as_secs() + 1).is_none());
    }

    #[test]
    fn state_cookie_from_future_is_rejected() {
        let signed = sign_value(b"key", "s.n.v.1000");
        assert!(open_state_cookie(b"key", &signed, 1000 - STATE_COOKIE_SKEW_SECS - 1).is_none());
    }

    #[test]
    fn state_cookie_tampered_timestamp_is_rejected() {
        let signed = sign_value(b"key", "s.n.v.1000");
        assert!(open_state_cookie(b"key", &signed.replacen("1000", "1500", 1), 1500).is_none());
        // a correctly signed cookie without a timestamp or with junk is rejected as well
        assert!(open_state_cookie(b"key", &sign_value(b"key", "s.n.v"), 1000).is_none());
        assert!(open_state_cookie(b"key", &sign_value(b"key", "s.n.v.x"), 1000).is_none());
        assert!(open_state_cookie(b"key", &sign_value(b"key", "s.n.v.1000.1"), 1000).is_none());
    }

    #[test]
    fn keycloak_urls_derive_from_the_public_url() {
        let config = AuthConfig {
            public_url: Some("https://app.example/".into()),
            ..AuthConfig::new("app")
        };
        let oidc = Oidc::new(&config).unwrap();
        assert_eq!(oidc.redirect_url.as_deref(), Some("https://app.example/auth/callback"));
        assert_eq!(oidc.post_logout_url.as_deref(), Some("https://app.example/login"));
    }

    #[test]
    fn explicit_redirect_url_wins() {
        let config = AuthConfig {
            public_url: Some("https://app.example".into()),
            oidc: Some(OidcConfig {
                issuer: "https://idp.example/realms/r".into(),
                client_id: "app".into(),
                client_secret: None,
                redirect_url: Some("https://other.example/cb".into()),
                required_role: "app".into(),
                roles_claim: "roles".into(),
            }),
            ..AuthConfig::new("app")
        };
        let oidc = Oidc::new(&config).unwrap();
        assert_eq!(oidc.redirect_url.as_deref(), Some("https://other.example/cb"));
        assert!(!oidc.is_enabled(), "no secret");
    }

    #[test]
    fn tokens_are_random_and_hashable() {
        assert_ne!(random_token(), random_token());
        assert_eq!(hash_session_id("x").len(), 64);
    }
}
