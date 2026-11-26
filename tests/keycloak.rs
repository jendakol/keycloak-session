//! The full login against a real Keycloak in Docker: `cargo test --test keycloak -- --ignored`.
//! `keycloak/realm.json` holds dummy credentials only.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use actix_web::cookie::Cookie;
use actix_web::dev::{Service, ServiceResponse};
use actix_web::http::{header, StatusCode};
use actix_web::test::{self, TestRequest};
use actix_web::{web, App, HttpResponse};
use async_trait::async_trait;
use chrono::Utc;
use keycloak_session::*;
use testcontainers::core::{IntoContainerPort, WaitFor};
use testcontainers::runners::AsyncRunner;
use testcontainers::{ContainerAsync, GenericImage, ImageExt};

/// Must match the redirect and post-logout URIs in the realm; Keycloak never calls it.
const APP_URL: &str = "http://localhost:8080";

#[derive(Default)]
struct Store {
    accounts: Mutex<Vec<(String, Option<String>)>>,
    sessions: Mutex<HashMap<String, StoredSession>>,
}

#[async_trait]
impl AuthStore for Store {
    async fn find_or_create_account(&self, sub: &str, username: Option<&str>) -> Result<(i64, bool), StoreError> {
        let mut accounts = self.accounts.lock().unwrap();
        if let Some(i) = accounts.iter().position(|(s, _)| s == sub) {
            return Ok((i as i64 + 1, false));
        }
        accounts.push((sub.to_string(), username.map(Into::into)));
        Ok((accounts.len() as i64, true))
    }

    async fn create_session(&self, session: StoredSession) -> Result<(), StoreError> {
        self.sessions.lock().unwrap().insert(session.id_hash.clone(), session);
        Ok(())
    }

    async fn find_valid_session(&self, id_hash: &str) -> Result<Option<StoredSession>, StoreError> {
        let sessions = self.sessions.lock().unwrap();
        Ok(sessions.get(id_hash).filter(|s| s.expires_at > Utc::now()).cloned())
    }

    async fn delete_session(&self, id_hash: &str) -> Result<(), StoreError> {
        self.sessions.lock().unwrap().remove(id_hash);
        Ok(())
    }
}

async fn start_keycloak() -> (ContainerAsync<GenericImage>, String) {
    let container = GenericImage::new("quay.io/keycloak/keycloak", "26.0.8")
        .with_exposed_port(8080.tcp())
        .with_wait_for(WaitFor::message_on_stdout("started in"))
        .with_copy_to(
            "/opt/keycloak/data/import/realm.json",
            include_bytes!("keycloak/realm.json").to_vec(),
        )
        .with_cmd(["start-dev", "--import-realm"])
        .with_startup_timeout(Duration::from_secs(180))
        .start()
        .await
        .expect("start the Keycloak container (is Docker running?)");
    let port = container.get_host_port_ipv4(8080).await.unwrap();
    (container, format!("http://127.0.0.1:{port}/realms/test"))
}

fn config(issuer: &str) -> AuthConfig {
    AuthConfig {
        environment: Environment::Local,
        public_url: Some(APP_URL.into()),
        oidc: Some(OidcConfig {
            issuer: issuer.into(),
            client_id: "app".into(),
            client_secret: Some(ClientSecret::new("test-secret".into())),
            redirect_url: None,
            required_role: "app-user".into(),
            roles_claim: "roles".into(),
        }),
        ..AuthConfig::new("app")
    }
}

async fn me(session: AuthSession) -> HttpResponse {
    HttpResponse::Ok().body(session.account_id.to_string())
}

fn location(res: &ServiceResponse) -> String {
    res.headers().get(header::LOCATION).unwrap().to_str().unwrap().to_string()
}

fn cookie(res: &ServiceResponse, name: &str) -> Cookie<'static> {
    res.response()
        .cookies()
        .find(|c| c.name() == name)
        .unwrap_or_else(|| panic!("no {name} cookie"))
        .into_owned()
}

fn browser() -> reqwest::Client {
    reqwest::Client::builder()
        .cookie_store(true)
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap()
}

fn redirect_of(res: &reqwest::Response) -> String {
    assert_eq!(res.status(), reqwest::StatusCode::FOUND, "{}", res.url());
    res.headers()[reqwest::header::LOCATION].to_str().unwrap().to_string()
}

/// The action of Keycloak's login form.
fn form_action(page: &str) -> String {
    let form = &page[page.find("id=\"kc-form-login\"").expect("no login form")..];
    let start = form.find("action=\"").unwrap() + "action=\"".len();
    form[start..start + form[start..].find('"').unwrap()].replace("&amp;", "&")
}

#[actix_web::test]
#[ignore = "needs Docker"]
async fn login_and_logout_against_keycloak() {
    let (_keycloak, issuer) = start_keycloak().await;
    let store = Arc::new(Store::default());
    let auth = Authenticator::new(config(&issuer), store.clone()).unwrap();
    let app = test::init_service(App::new().configure(|c| auth.configure(c)).route("/me", web::get().to(me))).await;

    let start_login = || async {
        let res = app.call(TestRequest::get().uri("/auth/login").to_request()).await.unwrap();
        assert_eq!(res.status(), StatusCode::FOUND);
        let to = location(&res);
        assert!(to.starts_with(&format!("{issuer}/protocol/openid-connect/auth?")), "{to}");
        (to, cookie(&res, "app-oidc"))
    };
    let sign_in = |browser: reqwest::Client, to: String, user: &'static str| async move {
        let page = browser.get(&to).send().await.unwrap();
        assert_eq!(page.status(), reqwest::StatusCode::OK);
        let action = form_action(&page.text().await.unwrap());
        let res = browser
            .post(action)
            .form(&[("username", user), ("password", user), ("credentialId", "")])
            .send()
            .await
            .unwrap();
        redirect_of(&res)
    };
    let callback = |url: String, state: Cookie<'static>| {
        let path = url
            .strip_prefix(APP_URL)
            .filter(|p| p.starts_with("/auth/callback?"))
            .unwrap_or_else(|| panic!("not our callback: {url}"))
            .to_string();
        let app = &app;
        async move { app.call(TestRequest::get().uri(&path).cookie(state).to_request()).await.unwrap() }
    };

    // A user with the role gets a session
    let alice = browser();
    let (to, state) = start_login().await;
    let res = callback(sign_in(alice.clone(), to, "alice").await, state).await;
    assert_eq!(location(&res), "/");
    let session = cookie(&res, "app-session");
    assert_eq!(store.accounts.lock().unwrap()[0].1.as_deref(), Some("alice"));

    let res = app
        .call(TestRequest::get().uri("/me").cookie(session.clone()).to_request())
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    assert_eq!(test::read_body(res).await, "1");

    // Keycloak remembers the login: the next one skips the form
    let (to, _) = start_login().await;
    let again = redirect_of(&alice.get(&to).send().await.unwrap());
    assert!(again.starts_with(&format!("{APP_URL}/auth/callback?")), "{again}");

    // Logout ends both sessions
    let csrf = store.sessions.lock().unwrap().values().next().unwrap().csrf_token.clone();
    let res = app
        .call(
            TestRequest::post()
                .uri("/auth/logout")
                .cookie(session.clone())
                .insert_header((CSRF_HEADER, csrf))
                .to_request(),
        )
        .await
        .unwrap();
    let to = location(&res);
    assert!(to.starts_with(&format!("{issuer}/protocol/openid-connect/logout?")), "{to}");
    assert!(store.sessions.lock().unwrap().is_empty());
    let back = redirect_of(&alice.get(&to).send().await.unwrap());
    assert!(back.starts_with(&format!("{APP_URL}/login")), "{back}");

    let res = app.call(TestRequest::get().uri("/me").cookie(session).to_request()).await.unwrap();
    assert_eq!(res.status(), StatusCode::UNAUTHORIZED);
    let (to, _) = start_login().await;
    let page = alice.get(&to).send().await.unwrap();
    assert_eq!(page.status(), reqwest::StatusCode::OK, "Keycloak still has the session");

    // A user without the role is denied
    let (to, state) = start_login().await;
    let res = callback(sign_in(browser(), to, "bob").await, state).await;
    assert_eq!(location(&res), "/login?error=denied");
    assert!(store.sessions.lock().unwrap().is_empty());
}
