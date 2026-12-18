//! The full login against a mock IdP (discovery, JWKS, token endpoint). The keys in this directory are test-only.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use axum::extract::State;
use axum::http::HeaderMap;
use axum::routing::{get, post};
use axum::{Form, Json, Router};
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;
use base64::Engine;
use openidconnect::core::{CoreHmacKey, CoreJwsSigningAlgorithm, CoreRsaPrivateSigningKey};
use openidconnect::url::Url;
use openidconnect::{JsonWebKeyId, PrivateSigningKey};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

use super::support::{call, Cookie, Req, Response, StatusCode};
use super::MemoryStore;
use crate::*;

const KEY_1: &str = include_str!("idp-key-1.pem");
const KEY_2: &str = include_str!("idp-key-2.pem");
const SECRET: &str = "test-secret";
const CODE: &str = "the-code";

fn rsa_key(pem: &str, kid: &str) -> CoreRsaPrivateSigningKey {
    CoreRsaPrivateSigningKey::from_pem(pem, Some(JsonWebKeyId::new(kid.into()))).unwrap()
}

#[derive(Default)]
struct Idp {
    issuer: String,
    jwks: Value,
    /// The `id_token` the token endpoint returns next.
    id_token: Mutex<Option<String>>,
    /// Form bodies and whether the client authenticated, per token request.
    token_requests: Mutex<Vec<(HashMap<String, String>, bool)>>,
}

async fn discovery(State(idp): State<Arc<Idp>>) -> Json<Value> {
    let i = &idp.issuer;
    Json(json!({
        "issuer": i,
        "authorization_endpoint": format!("{i}/auth"),
        "token_endpoint": format!("{i}/token"),
        "jwks_uri": format!("{i}/certs"),
        "end_session_endpoint": format!("{i}/logout"),
        "response_types_supported": ["code"],
        "subject_types_supported": ["public"],
        "id_token_signing_alg_values_supported": ["RS256"],
    }))
}

async fn certs(State(idp): State<Arc<Idp>>) -> Json<Value> {
    Json(idp.jwks.clone())
}

async fn token(State(idp): State<Arc<Idp>>, headers: HeaderMap, Form(form): Form<HashMap<String, String>>) -> Json<Value> {
    let basic = format!(
        "Basic {}",
        base64::engine::general_purpose::STANDARD.encode(format!("app:{SECRET}"))
    );
    let authenticated = headers.get("authorization").and_then(|h| h.to_str().ok()) == Some(basic.as_str());
    idp.token_requests.lock().unwrap().push((form, authenticated));

    let mut body = json!({"access_token": "at", "token_type": "Bearer", "expires_in": 300});
    if let Some(id_token) = idp.id_token.lock().unwrap().clone() {
        body["id_token"] = json!(id_token);
    }
    Json(body)
}

async fn start_idp() -> Arc<Idp> {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let issuer = format!("http://{}/realms/test", listener.local_addr().unwrap());
    let jwks = json!({ "keys": [rsa_key(KEY_1, "k1").as_verification_key()] });
    let idp = Arc::new(Idp {
        issuer,
        jwks,
        ..Default::default()
    });

    let app = Router::new()
        .route("/realms/test/.well-known/openid-configuration", get(discovery))
        .route("/realms/test/certs", get(certs))
        .route("/realms/test/token", post(token))
        .with_state(idp.clone());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    idp
}

fn setup(idp: &Idp) -> (Authenticator, Arc<MemoryStore>) {
    let config = AuthConfig {
        environment: Environment::Local,
        public_url: Some("http://app.example".into()),
        oidc: Some(OidcConfig {
            issuer: idp.issuer.clone(),
            client_id: "app".into(),
            client_secret: Some(ClientSecret::new(SECRET.into())),
            redirect_url: None,
            required_role: "app-user".into(),
            roles_claim: "roles".into(),
        }),
        ..AuthConfig::new("app")
    };
    let store = Arc::new(MemoryStore::default());
    (Authenticator::new(config, store.clone()).unwrap(), store)
}

struct Started {
    state: String,
    nonce: String,
    challenge: String,
    cookie: Cookie,
}

async fn start_login(auth: &Authenticator) -> Started {
    start_login_at(auth, "/auth/login").await
}

async fn start_login_at(auth: &Authenticator, path: &str) -> Started {
    let res = call(auth, Req::get(path)).await;
    assert_eq!(res.status, StatusCode::FOUND);
    let url = Url::parse(res.location.as_deref().unwrap()).unwrap();
    let query: HashMap<_, _> = url.query_pairs().into_owned().collect();
    assert!(url.path().ends_with("/realms/test/auth"));
    assert_eq!(query["client_id"], "app");
    assert_eq!(query["redirect_uri"], "http://app.example/auth/callback");
    assert_eq!(query["code_challenge_method"], "S256");
    Started {
        state: query["state"].clone(),
        nonce: query["nonce"].clone(),
        challenge: query["code_challenge"].clone(),
        cookie: res.cookie("app-oidc").clone(),
    }
}

async fn callback(auth: &Authenticator, started: &Started) -> Response {
    let req = Req::get(&format!("/auth/callback?code={CODE}&state={}", started.state)).cookie("app-oidc", &started.cookie.value);
    call(auth, req).await
}

fn claims(idp: &Idp, nonce: &str) -> Value {
    let now = chrono::Utc::now().timestamp();
    json!({
        "iss": idp.issuer,
        "aud": "app",
        "sub": "user-1",
        "iat": now,
        "exp": now + 300,
        "nonce": nonce,
        "preferred_username": "alice",
        "roles": ["app-user"],
    })
}

fn jwt(header: Value, claims: &Value, sign: impl Fn(&[u8]) -> Vec<u8>) -> String {
    let input = format!("{}.{}", B64.encode(header.to_string()), B64.encode(claims.to_string()));
    let signature = sign(input.as_bytes());
    format!("{input}.{}", B64.encode(signature))
}

fn rs256(pem: &str, kid: &str, claims: &Value) -> String {
    let key = rsa_key(pem, kid);
    jwt(json!({"alg": "RS256", "kid": kid, "typ": "JWT"}), claims, |m| {
        key.sign(&CoreJwsSigningAlgorithm::RsaSsaPkcs1V15Sha256, m).unwrap()
    })
}

/// Runs a whole login where the IdP returns `id_token(nonce)`.
async fn login_with(idp: &Idp, auth: &Authenticator, id_token: impl FnOnce(&str) -> String) -> Response {
    let started = start_login(auth).await;
    *idp.id_token.lock().unwrap() = Some(id_token(&started.nonce));
    callback(auth, &started).await
}

/// Builds the ID token for the given nonce.
type MakeToken = fn(&Idp, &str) -> String;

fn location(res: &Response) -> &str {
    res.location.as_deref().unwrap()
}

#[tokio::test]
async fn login_creates_a_session() {
    let idp = start_idp().await;
    let (auth, store) = setup(&idp);
    let started = start_login(&auth).await;
    let id_token = rs256(KEY_1, "k1", &claims(&idp, &started.nonce));
    *idp.id_token.lock().unwrap() = Some(id_token.clone());

    let res = callback(&auth, &started).await;
    assert_eq!((res.status, location(&res)), (StatusCode::FOUND, "/"));
    assert!(!res.cookie("app-session").value.is_empty());
    assert_eq!(res.cookie("app-oidc").max_age, Some(0));

    assert_eq!(*store.accounts.lock().unwrap(), ["user-1"]);
    let sessions = store.sessions.lock().unwrap();
    let session = sessions.values().next().unwrap();
    assert_eq!((session.account_id, session.id_token.as_deref()), (1, Some(id_token.as_str())));

    // PKCE and client authentication reached the token endpoint
    let requests = idp.token_requests.lock().unwrap();
    let (form, authenticated) = &requests[0];
    assert!(authenticated);
    assert_eq!(form["grant_type"], "authorization_code");
    assert_eq!(form["code"], CODE);
    assert_eq!(form["redirect_uri"], "http://app.example/auth/callback");
    assert_eq!(B64.encode(Sha256::digest(form["code_verifier"].as_bytes())), started.challenge);
}

#[tokio::test]
async fn login_returns_to_the_requested_local_path() {
    let idp = start_idp().await;
    let (auth, _store) = setup(&idp);
    let started = start_login_at(&auth, "/auth/login?return_url=%2Frecipes%3Fq%3D1").await;
    *idp.id_token.lock().unwrap() = Some(rs256(KEY_1, "k1", &claims(&idp, &started.nonce)));

    let res = callback(&auth, &started).await;
    assert_eq!((res.status, location(&res)), (StatusCode::FOUND, "/recipes?q=1"));
}

#[tokio::test]
async fn login_ignores_a_foreign_return_target() {
    let idp = start_idp().await;
    let (auth, _store) = setup(&idp);
    for target in ["https%3A%2F%2Fevil.example", "%2F%2Fevil.example", "%2F%5Cevil.example"] {
        let started = start_login_at(&auth, &format!("/auth/login?return_url={target}")).await;
        *idp.id_token.lock().unwrap() = Some(rs256(KEY_1, "k1", &claims(&idp, &started.nonce)));
        let res = callback(&auth, &started).await;
        assert_eq!(location(&res), "/", "{target}");
    }
}

#[tokio::test]
async fn state_cannot_be_replayed() {
    let idp = start_idp().await;
    let (auth, store) = setup(&idp);
    let started = start_login(&auth).await;
    *idp.id_token.lock().unwrap() = Some(rs256(KEY_1, "k1", &claims(&idp, &started.nonce)));

    assert_eq!(location(&callback(&auth, &started).await), "/");
    assert_eq!(location(&callback(&auth, &started).await), "/login?error=failed");
    assert_eq!(idp.token_requests.lock().unwrap().len(), 1, "the replay must not reach the IdP");
    assert_eq!(store.sessions.lock().unwrap().len(), 1);
}

#[tokio::test]
async fn missing_role_is_denied() {
    let idp = start_idp().await;
    let (auth, store) = setup(&idp);
    let cases: [fn(&mut Value); 4] = [
        |c| c["roles"] = json!(["admin"]),
        |c| c["roles"] = json!("app-user"),
        |c| _ = c.as_object_mut().unwrap().remove("roles"),
        // only a top-level claim counts
        |c| {
            c.as_object_mut().unwrap().remove("roles");
            c["realm_access"] = json!({"roles": ["app-user"]});
        },
    ];
    for change in cases {
        let res = login_with(&idp, &auth, |nonce| {
            let mut c = claims(&idp, nonce);
            change(&mut c);
            rs256(KEY_1, "k1", &c)
        })
        .await;
        assert_eq!(location(&res), "/login?error=denied");
    }
    assert!(store.sessions.lock().unwrap().is_empty());
}

#[tokio::test]
async fn invalid_id_tokens_are_rejected() {
    let idp = start_idp().await;
    let (auth, store) = setup(&idp);
    let now = chrono::Utc::now().timestamp();
    let tamper = |change: fn(&mut Value, i64)| move |c: &mut Value| change(c, now);
    let claim_cases = [
        ("wrong nonce", tamper(|c, _| c["nonce"] = json!("other"))),
        ("no nonce", tamper(|c, _| _ = c.as_object_mut().unwrap().remove("nonce"))),
        ("wrong audience", tamper(|c, _| c["aud"] = json!("other"))),
        ("extra audience", tamper(|c, _| c["aud"] = json!(["app", "other"]))),
        ("wrong issuer", tamper(|c, _| c["iss"] = json!("http://evil.example/realms/test"))),
        ("expired", tamper(|c, now| c["exp"] = json!(now - 600))),
    ];
    for (name, change) in claim_cases {
        let res = login_with(&idp, &auth, |nonce| {
            let mut c = claims(&idp, nonce);
            change(&mut c);
            rs256(KEY_1, "k1", &c)
        })
        .await;
        assert_eq!(location(&res), "/login?error=failed", "{name}");
    }

    let token_cases: [(&str, MakeToken); 5] = [
        ("unknown key", |idp, nonce| rs256(KEY_2, "k1", &claims(idp, nonce))),
        ("unknown kid", |idp, nonce| rs256(KEY_2, "k2", &claims(idp, nonce))),
        ("HS256 with the client secret", |idp, nonce| {
            let key = CoreHmacKey::new(SECRET.as_bytes());
            jwt(json!({"alg": "HS256", "typ": "JWT"}), &claims(idp, nonce), |m| {
                key.sign(&CoreJwsSigningAlgorithm::HmacSha256, m).unwrap()
            })
        }),
        ("alg none", |idp, nonce| {
            jwt(json!({"alg": "none"}), &claims(idp, nonce), |_| Vec::new())
        }),
        ("tampered payload", |idp, nonce| {
            let signed = rs256(KEY_1, "k1", &claims(idp, nonce));
            let mut parts: Vec<&str> = signed.split('.').collect();
            let mut forged = claims(idp, nonce);
            forged["sub"] = json!("admin");
            let payload = B64.encode(forged.to_string());
            parts[1] = &payload;
            parts.join(".")
        }),
    ];
    for (name, make) in token_cases {
        let res = login_with(&idp, &auth, |nonce| make(&idp, nonce)).await;
        assert_eq!(location(&res), "/login?error=failed", "{name}");
    }

    assert!(store.sessions.lock().unwrap().is_empty());
    assert!(store.accounts.lock().unwrap().is_empty());
}

#[tokio::test]
async fn missing_id_token_fails() {
    let idp = start_idp().await;
    let (auth, store) = setup(&idp);
    let started = start_login(&auth).await;
    assert_eq!(location(&callback(&auth, &started).await), "/login?error=failed");
    assert!(store.sessions.lock().unwrap().is_empty());
}

#[tokio::test]
async fn forged_callbacks_do_not_end_a_login_in_flight() {
    let idp = start_idp().await;
    let (auth, store) = setup(&idp);
    let started = start_login(&auth).await;
    let with_cookie = |uri: String| Req::get(&uri).cookie("app-oidc", &started.cookie.value);

    for uri in [
        "/auth/callback?error=access_denied&state=forged",
        "/auth/callback?error=access_denied",
        "/auth/callback?code=x&state=forged",
        "/auth/callback?code=x",
        "/auth/callback",
    ] {
        let res = call(&auth, with_cookie(uri.to_string())).await;
        assert_eq!(location(&res), "/login?error=failed", "{uri}");
        assert!(res.cookies.is_empty(), "{uri}: the state cookie must survive");
    }
    assert!(idp.token_requests.lock().unwrap().is_empty());

    *idp.id_token.lock().unwrap() = Some(rs256(KEY_1, "k1", &claims(&idp, &started.nonce)));
    assert_eq!(location(&callback(&auth, &started).await), "/");
    assert_eq!(store.sessions.lock().unwrap().len(), 1);
}

#[tokio::test]
async fn idp_error_ends_our_own_login() {
    let idp = start_idp().await;
    let (auth, _) = setup(&idp);
    let started = start_login(&auth).await;
    let res = call(
        &auth,
        Req::get(&format!("/auth/callback?error=access_denied&state={}", started.state)).cookie("app-oidc", &started.cookie.value),
    )
    .await;
    assert_eq!(location(&res), "/login?error=denied");
    assert_eq!(res.cookie("app-oidc").max_age, Some(0));
}

#[tokio::test]
async fn logout_ends_the_keycloak_session() {
    let idp = start_idp().await;
    let (auth, store) = setup(&idp);
    let started = start_login(&auth).await;
    let id_token = rs256(KEY_1, "k1", &claims(&idp, &started.nonce));
    *idp.id_token.lock().unwrap() = Some(id_token.clone());
    let res = callback(&auth, &started).await;
    let session = res.cookie("app-session").clone();
    let csrf = store.sessions.lock().unwrap().values().next().unwrap().csrf_token.clone();

    let req = Req::post("/auth/logout")
        .cookie("app-session", &session.value)
        .header(CSRF_HEADER, &csrf);
    let res = call(&auth, req).await;
    let url = Url::parse(location(&res)).unwrap();
    let query: HashMap<_, _> = url.query_pairs().into_owned().collect();
    assert_eq!(url.as_str().split('?').next().unwrap(), format!("{}/logout", idp.issuer));
    assert_eq!(query["id_token_hint"], id_token);
    assert_eq!(query["client_id"], "app");
    assert_eq!(query["post_logout_redirect_uri"], "http://app.example/login");
    assert!(store.sessions.lock().unwrap().is_empty());
}
