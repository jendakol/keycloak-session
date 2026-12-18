//! The axum 0.8 adapter: `Authenticator::router` and the `AuthSession` extractor.

use axum::body::{to_bytes, Body};
use axum::extract::{FromRef, FromRequestParts, Query, Request, State};
use axum::handler::Handler;
use axum::http::header::{CONTENT_TYPE, COOKIE, LOCATION, SET_COOKIE};
use axum::http::request::Parts;
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post, MethodRouter};
use axum::Router;

use super::{cookie_value, is_safe_method};
use crate::flow::{self, CallbackParams, LogoutForm, Reply};
use crate::session::{authenticate, AuthError, AuthSession, CSRF_HEADER};
use crate::Authenticator;

/// The logout form is tiny; anything larger is ignored like a missing field.
const FORM_LIMIT: usize = 16 * 1024;

impl Authenticator {
    /// The login, callback and logout routes (and dev-login), to be merged into the application's router.
    ///
    /// The router brings its own state, so it fits any `Router<S>`. The [`AuthSession`] extractor reads the
    /// `Authenticator` from the application's state: implement `FromRef<AppState> for Authenticator` (or use the
    /// `Authenticator` as the state itself). Other methods on these paths (HEAD included) are answered with 405.
    pub fn router<S>(&self) -> Router<S>
    where
        S: Clone + Send + Sync + 'static,
    {
        let prefix = &self.config().route_prefix;
        let router = Router::new()
            .route(&format!("{prefix}/login"), get_only(login))
            .route(&format!("{prefix}/callback"), get_only(callback))
            .route(&format!("{prefix}/logout"), post(logout));

        #[cfg(feature = "dev-login")]
        let router = router.route(&format!("{prefix}/dev-login"), get_only(dev_login));

        router.with_state(self.clone())
    }
}

/// `get` also answers HEAD with the GET handler; these routes start a login, so HEAD is refused.
fn get_only<H, T>(handler: H) -> MethodRouter<Authenticator>
where
    H: Handler<T, Authenticator>,
    T: 'static,
{
    get(handler).head(|| async { StatusCode::METHOD_NOT_ALLOWED })
}

fn respond(reply: Reply) -> Response {
    let mut response = Response::new(reply.body.map_or_else(Body::empty, Body::from));
    *response.status_mut() = StatusCode::from_u16(reply.status).expect("valid status");
    let headers = response.headers_mut();
    if let Some(location) = &reply.location {
        match HeaderValue::from_str(location) {
            Ok(value) => {
                headers.insert(LOCATION, value);
            }
            Err(_) => return StatusCode::INTERNAL_SERVER_ERROR.into_response(),
        }
    }
    for cookie in &reply.cookies {
        // a cookie we cannot send must not pass silently: logout relies on clearing it
        match HeaderValue::from_str(&cookie.header_value()) {
            Ok(value) => {
                headers.append(SET_COOKIE, value);
            }
            Err(_) => return StatusCode::INTERNAL_SERVER_ERROR.into_response(),
        }
    }
    response
}

fn cookie_of<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    cookie_value(headers.get_all(COOKIE).iter().filter_map(|v| v.to_str().ok()), name)
}

fn csrf_of(headers: &HeaderMap) -> Option<&str> {
    headers.get(CSRF_HEADER).and_then(|h| h.to_str().ok())
}

async fn login(State(auth): State<Authenticator>, Query(params): Query<flow::LoginParams>) -> Response {
    respond(flow::login(&auth, params).await)
}

async fn callback(State(auth): State<Authenticator>, headers: HeaderMap, Query(params): Query<CallbackParams>) -> Response {
    let state = cookie_of(&headers, auth.state_cookie_name());
    respond(flow::callback(&auth, params, state).await)
}

async fn logout(State(auth): State<Authenticator>, request: Request) -> Response {
    let (parts, body) = request.into_parts();
    let is_form = parts
        .headers
        .get(CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.split(';').next())
        .is_some_and(|v| v.trim().eq_ignore_ascii_case("application/x-www-form-urlencoded"));
    let field = match is_form {
        true => to_bytes(body, FORM_LIMIT)
            .await
            .ok()
            .and_then(|bytes| serde_urlencoded::from_bytes::<LogoutForm>(&bytes).ok())
            .and_then(|f| f.csrf_token),
        false => None,
    };

    let session = cookie_of(&parts.headers, auth.session_cookie_name());
    respond(flow::logout(&auth, session, csrf_of(&parts.headers), field.as_deref()).await)
}

#[cfg(feature = "dev-login")]
async fn dev_login(State(auth): State<Authenticator>, Query(params): Query<flow::DevLoginParams>) -> Response {
    respond(flow::dev_login(&auth, params.account).await)
}

impl IntoResponse for AuthError {
    fn into_response(self) -> Response {
        let mut response = Response::new(Body::from(self.json_body()));
        *response.status_mut() = StatusCode::from_u16(self.status()).expect("valid status");
        response
            .headers_mut()
            .insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
        response
    }
}

/// Needs the [`Authenticator`] in the application state (`FromRef`).
impl<S> FromRequestParts<S> for AuthSession
where
    Authenticator: FromRef<S>,
    S: Send + Sync,
{
    type Rejection = AuthError;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, Self::Rejection> {
        let auth = Authenticator::from_ref(state);
        let cookie = cookie_of(&parts.headers, auth.session_cookie_name());
        authenticate(&auth, cookie, is_safe_method(parts.method.as_str()), csrf_of(&parts.headers)).await
    }
}
