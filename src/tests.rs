//! HTTP behaviour over an in-memory store; `idp` runs the full login against a mock IdP.

mod idp;

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use chrono::Utc;
use serde_json::json;

use crate::oidc::hash_session_id;
use crate::*;

#[path = "../tests/support/mod.rs"]
mod support;
use support::{call, Req, StatusCode};

#[derive(Default)]
struct MemoryStore {
    accounts: Mutex<Vec<String>>,
    sessions: Mutex<HashMap<String, StoredSession>>,
    fail_delete: AtomicBool,
    fail_find: AtomicBool,
}

#[async_trait]
impl AuthStore for MemoryStore {
    async fn find_or_create_account(&self, sub: &str, _preferred_username: Option<&str>) -> Result<(i64, bool), StoreError> {
        let mut accounts = self.accounts.lock().unwrap();
        if let Some(i) = accounts.iter().position(|s| s == sub) {
            return Ok((i as i64 + 1, false));
        }
        accounts.push(sub.to_string());
        Ok((accounts.len() as i64, true))
    }

    async fn account_exists(&self, account_id: i64) -> Result<bool, StoreError> {
        Ok(account_id >= 1 && account_id as usize <= self.accounts.lock().unwrap().len())
    }

    async fn create_session(&self, session: StoredSession) -> Result<(), StoreError> {
        self.sessions.lock().unwrap().insert(session.id_hash.clone(), session);
        Ok(())
    }

    // Deliberately ignores the expiry: the library must check it as well
    async fn find_valid_session(&self, id_hash: &str) -> Result<Option<StoredSession>, StoreError> {
        if self.fail_find.load(Ordering::Relaxed) {
            return Err("db down".into());
        }
        Ok(self.sessions.lock().unwrap().get(id_hash).cloned())
    }

    async fn delete_session(&self, id_hash: &str) -> Result<(), StoreError> {
        if self.fail_delete.load(Ordering::Relaxed) {
            return Err("db down".into());
        }
        self.sessions.lock().unwrap().remove(id_hash);
        Ok(())
    }
}

fn local_config() -> AuthConfig {
    AuthConfig {
        environment: Environment::Local,
        ..AuthConfig::new("app")
    }
}

/// Enabled, but pointing nowhere: only the paths that fail before any network call may be used.
fn enabled_config() -> AuthConfig {
    AuthConfig {
        public_url: Some("https://app.example/".into()),
        oidc: Some(OidcConfig {
            issuer: "https://127.0.0.1:9/realms/test".into(),
            client_id: "app".into(),
            client_secret: Some(ClientSecret::new("secret".into())),
            redirect_url: None,
            required_role: "app".into(),
            roles_claim: "roles".into(),
        }),
        ..AuthConfig::new("app")
    }
}

fn setup(config: AuthConfig) -> (Authenticator, Arc<MemoryStore>) {
    let store = Arc::new(MemoryStore::default());
    (Authenticator::new(config, store.clone()).unwrap(), store)
}

fn with_session(req: Req, auth: &Authenticator, session: &NewSession) -> Req {
    req.cookie(auth.session_cookie_name(), &session.id)
}

#[test]
fn cookie_names_follow_the_environment() {
    let (prod, _) = setup(AuthConfig::new("myapp"));
    assert_eq!(prod.session_cookie_name(), "__Host-myapp-session");
    assert_eq!(prod.state_cookie_name(), "__Host-myapp-oidc");
    assert_eq!(prod.state_cookie_path(), "/");
    assert!(prod.secure_cookies());

    let (local, _) = setup(AuthConfig {
        environment: Environment::Local,
        ..AuthConfig::new("myapp")
    });
    assert_eq!(local.session_cookie_name(), "myapp-session");
    assert_eq!(local.state_cookie_name(), "myapp-oidc");
    assert_eq!(local.state_cookie_path(), "/auth");
    assert!(!local.secure_cookies());
}

#[test]
fn invalid_config_is_refused() {
    let store = Arc::new(MemoryStore::default());
    assert!(Authenticator::new(AuthConfig::new(""), store).is_err());
}

#[tokio::test]
async fn no_session_is_401_json() {
    let (auth, _) = setup(local_config());
    let res = call(&auth, Req::get("/whoami")).await;
    assert_eq!(res.status, StatusCode::UNAUTHORIZED);
    assert_eq!(res.json(), json!({"code": "unauthenticated"}));

    let res = call(&auth, Req::get("/whoami").cookie("app-session", "forged")).await;
    assert_eq!(res.status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn valid_session_passes_safe_methods_without_csrf() {
    let (auth, _) = setup(local_config());
    let session = auth.create_session(7).await.unwrap();
    let res = call(&auth, with_session(Req::get("/whoami"), &auth, &session)).await;
    assert_eq!(res.status, StatusCode::OK);
    assert_eq!(res.json(), json!({"account": 7}));
}

#[tokio::test]
async fn unsafe_method_needs_the_csrf_header() {
    let (auth, _) = setup(local_config());
    let session = auth.create_session(7).await.unwrap();

    let res = call(&auth, with_session(Req::post("/whoami"), &auth, &session)).await;
    assert_eq!(res.status, StatusCode::FORBIDDEN);
    assert_eq!(res.json(), json!({"code": "csrf_invalid"}));

    let wrong = with_session(Req::post("/whoami"), &auth, &session).header(CSRF_HEADER, "nope");
    assert_eq!(call(&auth, wrong).await.status, StatusCode::FORBIDDEN);

    let ok = with_session(Req::post("/whoami"), &auth, &session).header("X-CSRF-Token", &session.csrf_token);
    assert_eq!(call(&auth, ok).await.status, StatusCode::OK);
}

#[tokio::test]
async fn expired_session_is_rejected_even_if_the_store_returns_it() {
    let (auth, store) = setup(local_config());
    let session = auth.create_session(7).await.unwrap();
    store
        .sessions
        .lock()
        .unwrap()
        .get_mut(&hash_session_id(&session.id))
        .unwrap()
        .expires_at = Utc::now() - chrono::Duration::seconds(1);

    let res = call(&auth, with_session(Req::get("/whoami"), &auth, &session)).await;
    assert_eq!(res.status, StatusCode::UNAUTHORIZED);
}

/// With axum a missing `Authenticator` in the state is a compile error, so this exists for Actix only.
#[cfg(feature = "actix")]
#[tokio::test]
async fn extractor_without_configure_fails_closed() {
    use actix_web::test::{call_service, init_service, TestRequest};
    use actix_web::{web, App, HttpResponse};

    async fn whoami(_: AuthSession) -> HttpResponse {
        HttpResponse::Ok().finish()
    }
    let app = init_service(App::new().route("/whoami", web::get().to(whoami))).await;
    let res = call_service(&app, TestRequest::get().uri("/whoami").to_request()).await;
    assert_eq!(res.status(), actix_web::http::StatusCode::INTERNAL_SERVER_ERROR);
}

#[tokio::test]
async fn login_unconfigured_is_503() {
    let (auth, _) = setup(local_config());
    assert!(!auth.is_enabled());
    assert_eq!(call(&auth, Req::get("/auth/login")).await.status, StatusCode::SERVICE_UNAVAILABLE);
}

#[tokio::test]
async fn wrong_method_is_not_handled() {
    let (auth, _) = setup(local_config());
    // Actix: the method guards let other services (the SPA fallback) get the request, like the route macros.
    // axum: the matched path answers 405 itself.
    let expected = if cfg!(feature = "actix") {
        StatusCode::IM_A_TEAPOT
    } else {
        StatusCode::METHOD_NOT_ALLOWED
    };
    assert_eq!(call(&auth, Req::post("/auth/login")).await.status, expected);
    assert_eq!(call(&auth, Req::get("/auth/logout")).await.status, expected);
    // HEAD must not run the login flow either
    assert_eq!(call(&auth, Req::head("/auth/login")).await.status, expected);
    assert_eq!(call(&auth, Req::head("/auth/callback?code=c&state=s")).await.status, expected);
}

#[tokio::test]
async fn cleared_cookie_has_the_security_attributes_in_prod() {
    let (auth, _) = setup(AuthConfig::new("app"));
    let res = call(&auth, Req::post("/auth/logout")).await;
    let cookie = res.cookie("__Host-app-session");
    assert_eq!(cookie.value, "");
    assert_eq!(cookie.max_age, Some(0));
    assert_eq!(cookie.path.as_deref(), Some("/"));
    assert!(cookie.secure && cookie.http_only);
    assert_eq!(cookie.same_site.as_deref(), Some("Lax"));
}

#[tokio::test]
async fn cleared_cookie_has_the_security_attributes_locally() {
    let (auth, _) = setup(local_config());
    let res = call(&auth, Req::post("/auth/logout")).await;
    let cookie = res.cookie("app-session");
    assert_eq!(cookie.path.as_deref(), Some("/"));
    assert!(!cookie.secure && cookie.http_only);
    assert_eq!(cookie.same_site.as_deref(), Some("Lax"));
}

#[tokio::test]
async fn logout_form_content_type_is_case_insensitive() {
    let (auth, store) = setup(local_config());
    let session = auth.create_session(7).await.unwrap();
    let mut req = with_session(Req::post("/auth/logout"), &auth, &session).form(&[("csrf_token", &session.csrf_token)]);
    for (name, value) in &mut req.headers {
        if name.eq_ignore_ascii_case("content-type") {
            *value = value.to_uppercase();
        }
    }
    assert_eq!(call(&auth, req).await.status, StatusCode::FOUND);
    assert!(store.sessions.lock().unwrap().is_empty());
}

#[tokio::test]
async fn wrong_csrf_header_wins_over_a_correct_form_field() {
    let (auth, store) = setup(local_config());
    let session = auth.create_session(7).await.unwrap();
    let req = with_session(Req::post("/auth/logout"), &auth, &session)
        .header(CSRF_HEADER, "nope")
        .form(&[("csrf_token", &session.csrf_token)]);
    assert_eq!(call(&auth, req).await.status, StatusCode::FORBIDDEN);
    assert_eq!(store.sessions.lock().unwrap().len(), 1);
}

#[tokio::test]
async fn callback_unconfigured_fails_and_clears_the_state_cookie() {
    let (auth, _) = setup(local_config());
    let res = call(&auth, Req::get("/auth/callback?code=c&state=s")).await;
    assert_eq!(res.status, StatusCode::FOUND);
    assert_eq!(res.location.as_deref(), Some("/login?error=failed"));
    let cleared = res.cookie("app-oidc");
    assert_eq!(cleared.max_age, Some(0));
    assert_eq!(cleared.path.as_deref(), Some("/auth"));
}

#[tokio::test]
async fn callback_rejects_missing_and_forged_state_cookies() {
    let (auth, store) = setup(enabled_config());
    assert!(auth.is_enabled());

    let res = call(&auth, Req::get("/auth/callback?code=c&state=s")).await;
    assert_eq!(res.location.as_deref(), Some("/login?error=failed"));

    let forged = Req::get("/auth/callback?code=c&state=s").cookie("__Host-app-oidc", "s.n.v.1.00ff");
    let res = call(&auth, forged).await;
    assert_eq!(res.location.as_deref(), Some("/login?error=failed"));
    assert!(res.cookies.is_empty());
    assert!(store.sessions.lock().unwrap().is_empty());
}

#[tokio::test]
async fn callback_state_mismatch_fails() {
    let (auth, _) = setup(enabled_config());
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let cookie = auth.oidc().sign(&format!("other.n.v.{now}"));
    let req = Req::get("/auth/callback?code=c&state=s").cookie("__Host-app-oidc", &cookie);
    assert_eq!(call(&auth, req).await.location.as_deref(), Some("/login?error=failed"));
}

#[tokio::test]
async fn callback_idp_error_needs_our_state() {
    let (auth, _) = setup(enabled_config());
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let cookie = auth.oidc().sign(&format!("s.n.v.{now}"));
    let req = |uri: &str| Req::get(uri).cookie("__Host-app-oidc", &cookie);

    let res = call(&auth, req("/auth/callback?error=access_denied&state=s")).await;
    assert_eq!(res.location.as_deref(), Some("/login?error=denied"));
    let res = call(&auth, req("/auth/callback?error=server_error&state=s")).await;
    assert_eq!(res.location.as_deref(), Some("/login?error=failed"));

    for uri in ["/auth/callback?error=access_denied", "/auth/callback?error=access_denied&state=x"] {
        let res = call(&auth, req(uri)).await;
        assert_eq!(res.location.as_deref(), Some("/login?error=failed"));
        assert!(res.cookies.is_empty());
    }
    let res = call(&auth, Req::get("/auth/callback?error=access_denied&state=s")).await;
    assert_eq!(res.location.as_deref(), Some("/login?error=failed"));
}

#[tokio::test]
async fn custom_paths_are_used() {
    let (auth, _) = setup(AuthConfig {
        route_prefix: "/sso".into(),
        login_path: "/signin".into(),
        ..local_config()
    });
    let res = call(&auth, Req::get("/sso/callback")).await;
    assert_eq!(res.location.as_deref(), Some("/signin?error=failed"));
    assert_eq!(res.cookie("app-oidc").path.as_deref(), Some("/sso"));
    assert_eq!(call(&auth, Req::get("/auth/callback")).await.status, StatusCode::IM_A_TEAPOT);
}

#[tokio::test]
async fn logout_with_csrf_header_deletes_the_session() {
    let (auth, store) = setup(local_config());
    let session = auth.create_session(7).await.unwrap();
    let req = with_session(Req::post("/auth/logout"), &auth, &session).header(CSRF_HEADER, &session.csrf_token);
    let res = call(&auth, req).await;
    assert_eq!(res.status, StatusCode::FOUND);
    assert_eq!(res.location.as_deref(), Some("/login"));
    let cleared = res.cookie("app-session");
    assert_eq!((cleared.value.as_str(), cleared.path.as_deref()), ("", Some("/")));
    assert_eq!(cleared.max_age, Some(0));
    assert!(store.sessions.lock().unwrap().is_empty());
}

#[tokio::test]
async fn logout_clears_the_cookie_even_when_the_delete_fails() {
    let (auth, store) = setup(local_config());
    let session = auth.create_session(7).await.unwrap();
    store.fail_delete.store(true, Ordering::Relaxed);
    let req = with_session(Req::post("/auth/logout"), &auth, &session).header(CSRF_HEADER, &session.csrf_token);
    let res = call(&auth, req).await;
    assert_eq!(res.status, StatusCode::INTERNAL_SERVER_ERROR);
    let cleared = res.cookie("app-session");
    assert_eq!((cleared.value.as_str(), cleared.max_age), ("", Some(0)));
}

#[tokio::test]
async fn store_read_failure_is_500_not_logged_out() {
    let (auth, store) = setup(local_config());
    let session = auth.create_session(7).await.unwrap();
    store.fail_find.store(true, Ordering::Relaxed);

    let res = call(&auth, with_session(Req::get("/whoami"), &auth, &session)).await;
    assert_eq!(res.status, StatusCode::INTERNAL_SERVER_ERROR);
    assert_eq!(res.json(), json!({"code": "internal_error"}));

    let req = with_session(Req::post("/auth/logout"), &auth, &session).header(CSRF_HEADER, &session.csrf_token);
    let res = call(&auth, req).await;
    assert_eq!(res.status, StatusCode::INTERNAL_SERVER_ERROR);
    assert_eq!(res.location, None);
    let cleared = res.cookie("app-session");
    assert_eq!((cleared.value.as_str(), cleared.max_age), ("", Some(0)));
    assert_eq!(store.sessions.lock().unwrap().len(), 1);

    // without a cookie the store is not asked at all
    let res = call(&auth, Req::post("/auth/logout")).await;
    assert_eq!(res.location.as_deref(), Some("/login"));
}

#[tokio::test]
async fn logout_with_csrf_form_field() {
    let (auth, store) = setup(local_config());
    let session = auth.create_session(7).await.unwrap();
    let req = with_session(Req::post("/auth/logout"), &auth, &session).form(&[("csrf_token", &session.csrf_token)]);
    assert_eq!(call(&auth, req).await.status, StatusCode::FOUND);
    assert!(store.sessions.lock().unwrap().is_empty());
}

#[tokio::test]
async fn logout_without_csrf_keeps_the_session() {
    let (auth, store) = setup(local_config());
    let session = auth.create_session(7).await.unwrap();
    let res = call(&auth, with_session(Req::post("/auth/logout"), &auth, &session)).await;
    assert_eq!(res.status, StatusCode::FORBIDDEN);
    assert_eq!(store.sessions.lock().unwrap().len(), 1);
}

#[tokio::test]
async fn logout_without_session_just_redirects() {
    let (auth, _) = setup(local_config());
    let res = call(&auth, Req::post("/auth/logout")).await;
    assert_eq!(res.location.as_deref(), Some("/login"));
}

#[tokio::test]
async fn created_session_has_the_configured_ttl() {
    let (auth, store) = setup(AuthConfig {
        session_ttl: std::time::Duration::from_secs(3 * 3600),
        ..local_config()
    });
    let session = auth.create_session(7).await.unwrap();
    let stored = store.sessions.lock().unwrap()[&hash_session_id(&session.id)].clone();
    let ttl = stored.expires_at - Utc::now();
    assert!(ttl > chrono::Duration::minutes(179) && ttl <= chrono::Duration::hours(3));
    assert_eq!(stored.id_token, None);
    assert_ne!(stored.id_hash, session.id);
}

#[cfg(not(feature = "dev-login"))]
#[tokio::test]
async fn dev_login_is_absent_without_the_feature() {
    let (auth, store) = setup(local_config());
    store.accounts.lock().unwrap().push("x".into());
    assert_eq!(
        call(&auth, Req::get("/auth/dev-login?account=1")).await.status,
        StatusCode::IM_A_TEAPOT
    );
    assert!(store.sessions.lock().unwrap().is_empty());
}

#[cfg(feature = "dev-login")]
mod dev_login {
    use super::*;

    #[tokio::test]
    async fn is_404_in_prod() {
        let (auth, store) = setup(AuthConfig::new("app"));
        store.accounts.lock().unwrap().push("x".into());
        let res = call(&auth, Req::get("/auth/dev-login?account=1")).await;
        assert_eq!(res.status, StatusCode::NOT_FOUND);
        assert!(store.sessions.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn logs_in_locally() {
        let (auth, store) = setup(local_config());
        store.accounts.lock().unwrap().push("x".into());
        let res = call(&auth, Req::get("/auth/dev-login?account=1")).await;
        assert_eq!(res.status, StatusCode::FOUND);
        assert_eq!(res.location.as_deref(), Some("/"));
        assert!(!res.cookie("app-session").value.is_empty());

        assert_eq!(
            call(&auth, Req::get("/auth/dev-login?account=2")).await.status,
            StatusCode::NOT_FOUND
        );
    }
}
