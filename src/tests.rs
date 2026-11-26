//! HTTP behaviour over an in-memory store; `idp` runs the full login against a mock IdP.

mod idp;

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use actix_web::cookie::Cookie;
use actix_web::http::{header, Method, StatusCode};
use actix_web::test::{call_service, init_service, read_body, TestRequest};
use actix_web::{web, App, HttpResponse};
use async_trait::async_trait;
use chrono::Utc;
use serde_json::{json, Value};

use crate::oidc::hash_session_id;
use crate::*;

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

async fn whoami(session: AuthSession) -> HttpResponse {
    HttpResponse::Ok().json(json!({ "account": session.account_id }))
}

/// Stands for the SPA fallback; tells "not handled here" apart from a handler's own 404.
async fn fallback() -> HttpResponse {
    HttpResponse::ImATeapot().finish()
}

struct Response {
    status: StatusCode,
    location: Option<String>,
    cookies: Vec<Cookie<'static>>,
    body: Vec<u8>,
}

impl Response {
    fn json(&self) -> Value {
        serde_json::from_slice(&self.body).unwrap()
    }

    fn cookie(&self, name: &str) -> &Cookie<'static> {
        self.cookies
            .iter()
            .find(|c| c.name() == name)
            .unwrap_or_else(|| panic!("no cookie {name}"))
    }
}

async fn call(auth: &Authenticator, req: TestRequest) -> Response {
    let app = init_service(
        App::new()
            .configure(|cfg| auth.configure(cfg))
            .route("/whoami", web::get().to(whoami))
            .route("/whoami", web::post().to(whoami))
            .default_service(web::to(fallback)),
    )
    .await;
    let res = call_service(&app, req.to_request()).await;
    let status = res.status();
    let location = res.headers().get(header::LOCATION).map(|v| v.to_str().unwrap().to_string());
    let cookies = res.response().cookies().map(|c| c.into_owned()).collect();
    Response {
        status,
        location,
        cookies,
        body: read_body(res).await.to_vec(),
    }
}

fn with_session(req: TestRequest, auth: &Authenticator, session: &NewSession) -> TestRequest {
    req.cookie(Cookie::new(auth.session_cookie_name().to_string(), session.id.clone()))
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

#[actix_web::test]
async fn no_session_is_401_json() {
    let (auth, _) = setup(local_config());
    let res = call(&auth, TestRequest::get().uri("/whoami")).await;
    assert_eq!(res.status, StatusCode::UNAUTHORIZED);
    assert_eq!(res.json(), json!({"code": "unauthenticated"}));

    let res = call(
        &auth,
        TestRequest::get().uri("/whoami").cookie(Cookie::new("app-session", "forged")),
    )
    .await;
    assert_eq!(res.status, StatusCode::UNAUTHORIZED);
}

#[actix_web::test]
async fn valid_session_passes_safe_methods_without_csrf() {
    let (auth, _) = setup(local_config());
    let session = auth.create_session(7).await.unwrap();
    let res = call(&auth, with_session(TestRequest::get().uri("/whoami"), &auth, &session)).await;
    assert_eq!(res.status, StatusCode::OK);
    assert_eq!(res.json(), json!({"account": 7}));
}

#[actix_web::test]
async fn unsafe_method_needs_the_csrf_header() {
    let (auth, _) = setup(local_config());
    let session = auth.create_session(7).await.unwrap();

    let res = call(&auth, with_session(TestRequest::post().uri("/whoami"), &auth, &session)).await;
    assert_eq!(res.status, StatusCode::FORBIDDEN);
    assert_eq!(res.json(), json!({"code": "csrf_invalid"}));

    let wrong = with_session(TestRequest::post().uri("/whoami"), &auth, &session).insert_header((CSRF_HEADER, "nope"));
    assert_eq!(call(&auth, wrong).await.status, StatusCode::FORBIDDEN);

    let ok = with_session(TestRequest::post().uri("/whoami"), &auth, &session).insert_header(("X-CSRF-Token", session.csrf_token.clone()));
    assert_eq!(call(&auth, ok).await.status, StatusCode::OK);
}

#[actix_web::test]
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

    let res = call(&auth, with_session(TestRequest::get().uri("/whoami"), &auth, &session)).await;
    assert_eq!(res.status, StatusCode::UNAUTHORIZED);
}

#[actix_web::test]
async fn extractor_without_configure_fails_closed() {
    let app = init_service(App::new().route("/whoami", web::get().to(whoami))).await;
    let res = call_service(&app, TestRequest::get().uri("/whoami").to_request()).await;
    assert_eq!(res.status(), StatusCode::INTERNAL_SERVER_ERROR);
}

#[actix_web::test]
async fn login_unconfigured_is_503() {
    let (auth, _) = setup(local_config());
    assert!(!auth.is_enabled());
    assert_eq!(
        call(&auth, TestRequest::get().uri("/auth/login")).await.status,
        StatusCode::SERVICE_UNAVAILABLE
    );
}

#[actix_web::test]
async fn wrong_method_falls_through() {
    let (auth, _) = setup(local_config());
    // like the route macros: other services (the SPA fallback) still get the request
    assert_eq!(
        call(&auth, TestRequest::post().uri("/auth/login")).await.status,
        StatusCode::IM_A_TEAPOT
    );
    assert_eq!(
        call(&auth, TestRequest::get().uri("/auth/logout")).await.status,
        StatusCode::IM_A_TEAPOT
    );
}

#[actix_web::test]
async fn callback_unconfigured_fails_and_clears_the_state_cookie() {
    let (auth, _) = setup(local_config());
    let res = call(&auth, TestRequest::get().uri("/auth/callback?code=c&state=s")).await;
    assert_eq!(res.status, StatusCode::FOUND);
    assert_eq!(res.location.as_deref(), Some("/login?error=failed"));
    let cleared = res.cookie("app-oidc");
    assert_eq!(cleared.max_age(), Some(actix_web::cookie::time::Duration::ZERO));
    assert_eq!(cleared.path(), Some("/auth"));
}

#[actix_web::test]
async fn callback_rejects_missing_and_forged_state_cookies() {
    let (auth, store) = setup(enabled_config());
    assert!(auth.is_enabled());

    let res = call(&auth, TestRequest::get().uri("/auth/callback?code=c&state=s")).await;
    assert_eq!(res.location.as_deref(), Some("/login?error=failed"));

    let forged = TestRequest::get()
        .uri("/auth/callback?code=c&state=s")
        .cookie(Cookie::new("__Host-app-oidc", "s.n.v.1.00ff"));
    let res = call(&auth, forged).await;
    assert_eq!(res.location.as_deref(), Some("/login?error=failed"));
    assert!(res.cookies.is_empty());
    assert!(store.sessions.lock().unwrap().is_empty());
}

#[actix_web::test]
async fn callback_state_mismatch_fails() {
    let (auth, _) = setup(enabled_config());
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let cookie = auth.oidc().sign(&format!("other.n.v.{now}"));
    let req = TestRequest::get()
        .uri("/auth/callback?code=c&state=s")
        .cookie(Cookie::new("__Host-app-oidc", cookie));
    assert_eq!(call(&auth, req).await.location.as_deref(), Some("/login?error=failed"));
}

#[actix_web::test]
async fn callback_idp_error_needs_our_state() {
    let (auth, _) = setup(enabled_config());
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let cookie = auth.oidc().sign(&format!("s.n.v.{now}"));
    let req = |uri: &str| TestRequest::get().uri(uri).cookie(Cookie::new("__Host-app-oidc", cookie.clone()));

    let res = call(&auth, req("/auth/callback?error=access_denied&state=s")).await;
    assert_eq!(res.location.as_deref(), Some("/login?error=denied"));
    let res = call(&auth, req("/auth/callback?error=server_error&state=s")).await;
    assert_eq!(res.location.as_deref(), Some("/login?error=failed"));

    for uri in ["/auth/callback?error=access_denied", "/auth/callback?error=access_denied&state=x"] {
        let res = call(&auth, req(uri)).await;
        assert_eq!(res.location.as_deref(), Some("/login?error=failed"));
        assert!(res.cookies.is_empty());
    }
    let res = call(&auth, TestRequest::get().uri("/auth/callback?error=access_denied&state=s")).await;
    assert_eq!(res.location.as_deref(), Some("/login?error=failed"));
}

#[actix_web::test]
async fn custom_paths_are_used() {
    let (auth, _) = setup(AuthConfig {
        route_prefix: "/sso".into(),
        login_path: "/signin".into(),
        ..local_config()
    });
    let res = call(&auth, TestRequest::get().uri("/sso/callback")).await;
    assert_eq!(res.location.as_deref(), Some("/signin?error=failed"));
    assert_eq!(res.cookie("app-oidc").path(), Some("/sso"));
    assert_eq!(
        call(&auth, TestRequest::get().uri("/auth/callback")).await.status,
        StatusCode::IM_A_TEAPOT
    );
}

#[actix_web::test]
async fn logout_with_csrf_header_deletes_the_session() {
    let (auth, store) = setup(local_config());
    let session = auth.create_session(7).await.unwrap();
    let req =
        with_session(TestRequest::post().uri("/auth/logout"), &auth, &session).insert_header((CSRF_HEADER, session.csrf_token.clone()));
    let res = call(&auth, req).await;
    assert_eq!(res.status, StatusCode::FOUND);
    assert_eq!(res.location.as_deref(), Some("/login"));
    let cleared = res.cookie("app-session");
    assert_eq!((cleared.value(), cleared.path()), ("", Some("/")));
    assert_eq!(cleared.max_age(), Some(actix_web::cookie::time::Duration::ZERO));
    assert!(store.sessions.lock().unwrap().is_empty());
}

#[actix_web::test]
async fn logout_clears_the_cookie_even_when_the_delete_fails() {
    let (auth, store) = setup(local_config());
    let session = auth.create_session(7).await.unwrap();
    store.fail_delete.store(true, Ordering::Relaxed);
    let req =
        with_session(TestRequest::post().uri("/auth/logout"), &auth, &session).insert_header((CSRF_HEADER, session.csrf_token.clone()));
    let res = call(&auth, req).await;
    assert_eq!(res.status, StatusCode::INTERNAL_SERVER_ERROR);
    let cleared = res.cookie("app-session");
    assert_eq!(
        (cleared.value(), cleared.max_age()),
        ("", Some(actix_web::cookie::time::Duration::ZERO))
    );
}

#[actix_web::test]
async fn store_read_failure_is_500_not_logged_out() {
    let (auth, store) = setup(local_config());
    let session = auth.create_session(7).await.unwrap();
    store.fail_find.store(true, Ordering::Relaxed);

    let res = call(&auth, with_session(TestRequest::get().uri("/whoami"), &auth, &session)).await;
    assert_eq!(res.status, StatusCode::INTERNAL_SERVER_ERROR);
    assert_eq!(res.json(), json!({"code": "internal_error"}));

    let req =
        with_session(TestRequest::post().uri("/auth/logout"), &auth, &session).insert_header((CSRF_HEADER, session.csrf_token.clone()));
    let res = call(&auth, req).await;
    assert_eq!(res.status, StatusCode::INTERNAL_SERVER_ERROR);
    assert_eq!(res.location, None);
    let cleared = res.cookie("app-session");
    assert_eq!(
        (cleared.value(), cleared.max_age()),
        ("", Some(actix_web::cookie::time::Duration::ZERO))
    );
    assert_eq!(store.sessions.lock().unwrap().len(), 1);

    // without a cookie the store is not asked at all
    let res = call(&auth, TestRequest::post().uri("/auth/logout")).await;
    assert_eq!(res.location.as_deref(), Some("/login"));
}

#[actix_web::test]
async fn logout_with_csrf_form_field() {
    let (auth, store) = setup(local_config());
    let session = auth.create_session(7).await.unwrap();
    let req = with_session(TestRequest::post().uri("/auth/logout"), &auth, &session).set_form([("csrf_token", session.csrf_token.clone())]);
    assert_eq!(call(&auth, req).await.status, StatusCode::FOUND);
    assert!(store.sessions.lock().unwrap().is_empty());
}

#[actix_web::test]
async fn logout_without_csrf_keeps_the_session() {
    let (auth, store) = setup(local_config());
    let session = auth.create_session(7).await.unwrap();
    let res = call(&auth, with_session(TestRequest::post().uri("/auth/logout"), &auth, &session)).await;
    assert_eq!(res.status, StatusCode::FORBIDDEN);
    assert_eq!(store.sessions.lock().unwrap().len(), 1);
}

#[actix_web::test]
async fn logout_without_session_just_redirects() {
    let (auth, _) = setup(local_config());
    let res = call(&auth, TestRequest::default().method(Method::POST).uri("/auth/logout")).await;
    assert_eq!(res.location.as_deref(), Some("/login"));
}

#[actix_web::test]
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
#[actix_web::test]
async fn dev_login_is_absent_without_the_feature() {
    let (auth, store) = setup(local_config());
    store.accounts.lock().unwrap().push("x".into());
    assert_eq!(
        call(&auth, TestRequest::get().uri("/auth/dev-login?account=1")).await.status,
        StatusCode::IM_A_TEAPOT
    );
    assert!(store.sessions.lock().unwrap().is_empty());
}

#[cfg(feature = "dev-login")]
mod dev_login {
    use super::*;

    #[actix_web::test]
    async fn is_404_in_prod() {
        let (auth, store) = setup(AuthConfig::new("app"));
        store.accounts.lock().unwrap().push("x".into());
        let res = call(&auth, TestRequest::get().uri("/auth/dev-login?account=1")).await;
        assert_eq!(res.status, StatusCode::NOT_FOUND);
        assert!(store.sessions.lock().unwrap().is_empty());
    }

    #[actix_web::test]
    async fn logs_in_locally() {
        let (auth, store) = setup(local_config());
        store.accounts.lock().unwrap().push("x".into());
        let res = call(&auth, TestRequest::get().uri("/auth/dev-login?account=1")).await;
        assert_eq!(res.status, StatusCode::FOUND);
        assert_eq!(res.location.as_deref(), Some("/"));
        assert!(!res.cookie("app-session").value().is_empty());

        assert_eq!(
            call(&auth, TestRequest::get().uri("/auth/dev-login?account=2")).await.status,
            StatusCode::NOT_FOUND
        );
    }
}
