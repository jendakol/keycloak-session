//! A framework-neutral test client over the public API: the same scenarios run against Actix-web (feature `actix`,
//! preferred when both are enabled) or axum (feature `axum`). Included from `src/tests.rs` and `tests/keycloak.rs`.
#![allow(dead_code)]

use keycloak_session::{AuthSession, Authenticator};
use serde_json::Value;

pub use http::StatusCode;

pub struct Req {
    pub method: &'static str,
    pub uri: String,
    pub cookies: Vec<(String, String)>,
    pub headers: Vec<(String, String)>,
    pub form: Option<String>,
}

impl Req {
    fn new(method: &'static str, uri: &str) -> Self {
        Req {
            method,
            uri: uri.into(),
            cookies: Vec::new(),
            headers: Vec::new(),
            form: None,
        }
    }

    pub fn get(uri: &str) -> Self {
        Req::new("GET", uri)
    }

    pub fn head(uri: &str) -> Self {
        Req::new("HEAD", uri)
    }

    pub fn post(uri: &str) -> Self {
        Req::new("POST", uri)
    }

    pub fn cookie(mut self, name: &str, value: &str) -> Self {
        self.cookies.push((name.into(), value.into()));
        self
    }

    pub fn header(mut self, name: &str, value: &str) -> Self {
        self.headers.push((name.into(), value.into()));
        self
    }

    /// An urlencoded body; the values must not need escaping.
    pub fn form(mut self, pairs: &[(&str, &str)]) -> Self {
        let body: Vec<_> = pairs.iter().map(|(k, v)| format!("{k}={v}")).collect();
        self.form = Some(body.join("&"));
        self.headers
            .push(("content-type".into(), "application/x-www-form-urlencoded".into()));
        self
    }
}

#[derive(Debug, Clone)]
pub struct Cookie {
    pub name: String,
    pub value: String,
    pub path: Option<String>,
    pub max_age: Option<i64>,
    pub http_only: bool,
    pub secure: bool,
    pub same_site: Option<String>,
}

impl Cookie {
    /// Parses a `Set-Cookie` header value.
    fn parse(header: &str) -> Self {
        let mut parts = header.split(';').map(str::trim);
        let (name, value) = parts.next().unwrap().split_once('=').unwrap();
        let mut cookie = Cookie {
            name: name.into(),
            value: value.into(),
            path: None,
            max_age: None,
            http_only: false,
            secure: false,
            same_site: None,
        };
        for attr in parts {
            let (key, val) = attr.split_once('=').unwrap_or((attr, ""));
            match key.to_ascii_lowercase().as_str() {
                "path" => cookie.path = Some(val.into()),
                "max-age" => cookie.max_age = Some(val.parse().unwrap()),
                "httponly" => cookie.http_only = true,
                "secure" => cookie.secure = true,
                "samesite" => cookie.same_site = Some(val.into()),
                _ => {}
            }
        }
        cookie
    }
}

pub struct Response {
    pub status: StatusCode,
    pub location: Option<String>,
    pub cookies: Vec<Cookie>,
    pub body: Vec<u8>,
}

impl Response {
    pub fn json(&self) -> Value {
        serde_json::from_slice(&self.body).unwrap()
    }

    pub fn cookie(&self, name: &str) -> &Cookie {
        self.cookies
            .iter()
            .find(|c| c.name == name)
            .unwrap_or_else(|| panic!("no cookie {name}"))
    }

    fn from_parts(status: u16, location: Option<String>, set_cookies: Vec<String>, body: Vec<u8>) -> Self {
        Response {
            status: StatusCode::from_u16(status).unwrap(),
            location,
            cookies: set_cookies.iter().map(|c| Cookie::parse(c)).collect(),
            body,
        }
    }
}

async fn whoami_json(session: AuthSession) -> String {
    serde_json::json!({ "account": session.account_id }).to_string()
}

/// Calls the app with the auth routes, `GET`/`POST /whoami` (needs a session) and a fallback answering 418.
pub async fn call(auth: &Authenticator, req: Req) -> Response {
    backend::call(auth, req).await
}

#[cfg(feature = "actix")]
mod backend {
    use actix_web::http::header;
    use actix_web::test::{call_service, init_service, read_body, TestRequest};
    use actix_web::{web, App, HttpResponse};

    use super::*;

    async fn whoami(session: AuthSession) -> HttpResponse {
        HttpResponse::Ok().content_type("application/json").body(whoami_json(session).await)
    }

    async fn fallback() -> HttpResponse {
        HttpResponse::ImATeapot().finish()
    }

    pub async fn call(auth: &Authenticator, req: Req) -> Response {
        let app = init_service(
            App::new()
                .configure(|cfg| auth.configure(cfg))
                .route("/whoami", web::get().to(whoami))
                .route("/whoami", web::post().to(whoami))
                .default_service(web::to(fallback)),
        )
        .await;

        let mut request = TestRequest::default().method(req.method.parse().unwrap()).uri(&req.uri);
        for (name, value) in &req.cookies {
            request = request.cookie(actix_web::cookie::Cookie::new(name.clone(), value.clone()));
        }
        for (name, value) in &req.headers {
            request = request.insert_header((name.as_str(), value.as_str()));
        }
        if let Some(form) = req.form {
            request = request.set_payload(form);
        }

        let res = call_service(&app, request.to_request()).await;
        let location = res.headers().get(header::LOCATION).map(|v| v.to_str().unwrap().to_string());
        let set_cookies = res
            .headers()
            .get_all(header::SET_COOKIE)
            .map(|v| v.to_str().unwrap().to_string())
            .collect();
        Response::from_parts(res.status().as_u16(), location, set_cookies, read_body(res).await.to_vec())
    }
}

#[cfg(all(feature = "axum", not(feature = "actix")))]
mod backend {
    use axum::body::{to_bytes, Body};
    use axum::extract::FromRef;
    use axum::http::{header, Request, StatusCode};
    use axum::routing::get;
    use axum::Router;
    use tower::ServiceExt;

    use super::*;

    /// Like a real application state: the authenticator is reachable through `FromRef`.
    #[derive(Clone)]
    struct AppState {
        auth: Authenticator,
    }

    impl FromRef<AppState> for Authenticator {
        fn from_ref(state: &AppState) -> Authenticator {
            state.auth.clone()
        }
    }

    async fn whoami(session: AuthSession) -> ([(header::HeaderName, &'static str); 1], String) {
        ([(header::CONTENT_TYPE, "application/json")], whoami_json(session).await)
    }

    pub async fn call(auth: &Authenticator, req: Req) -> Response {
        let app: Router = Router::new()
            .route("/whoami", get(whoami).post(whoami))
            .merge(auth.router())
            .fallback(|| async { StatusCode::IM_A_TEAPOT })
            .with_state(AppState { auth: auth.clone() });

        let mut request = Request::builder().method(req.method).uri(&req.uri);
        if !req.cookies.is_empty() {
            let cookies: Vec<_> = req.cookies.iter().map(|(n, v)| format!("{n}={v}")).collect();
            request = request.header(header::COOKIE, cookies.join("; "));
        }
        for (name, value) in &req.headers {
            request = request.header(name, value);
        }
        let body = req.form.map_or_else(Body::empty, Body::from);

        let res = app.oneshot(request.body(body).unwrap()).await.unwrap();
        let status = res.status().as_u16();
        let location = res.headers().get(header::LOCATION).map(|v| v.to_str().unwrap().to_string());
        let set_cookies = res
            .headers()
            .get_all(header::SET_COOKIE)
            .iter()
            .map(|v| v.to_str().unwrap().to_string())
            .collect();
        Response::from_parts(
            status,
            location,
            set_cookies,
            to_bytes(res.into_body(), usize::MAX).await.unwrap().to_vec(),
        )
    }
}
