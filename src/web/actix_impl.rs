//! The Actix-web 4 adapter: `Authenticator::configure` and the `AuthSession` extractor.

use std::future::Future;
use std::pin::Pin;

use actix_web::dev::Payload;
use actix_web::http::header::{HeaderValue, LOCATION, SET_COOKIE};
use actix_web::http::StatusCode;
use actix_web::{guard, web, FromRequest, HttpRequest, HttpResponse, ResponseError};
use log::error;

use super::is_safe_method;
use crate::flow::{self, CallbackParams, Reply};
use crate::session::{authenticate, AuthError, AuthSession, CSRF_HEADER};
use crate::Authenticator;

impl Authenticator {
    /// Registers the routes and the app data the [`AuthSession`] extractor needs. Call it on the `App`, not in a scope.
    ///
    /// The routes have method guards (like the route macros): other methods fall through to later services.
    pub fn configure(&self, cfg: &mut web::ServiceConfig) {
        cfg.app_data(web::Data::new(self.clone()));

        let prefix = &self.config().route_prefix;
        cfg.service(web::resource(format!("{prefix}/login")).guard(guard::Get()).to(login))
            .service(web::resource(format!("{prefix}/callback")).guard(guard::Get()).to(callback))
            .service(web::resource(format!("{prefix}/logout")).guard(guard::Post()).to(logout));

        #[cfg(feature = "dev-login")]
        cfg.service(web::resource(format!("{prefix}/dev-login")).guard(guard::Get()).to(dev_login));
    }
}

fn respond(reply: Reply) -> HttpResponse {
    let mut response = HttpResponse::build(StatusCode::from_u16(reply.status).expect("valid status"));
    if let Some(location) = &reply.location {
        response.insert_header((LOCATION, location.as_str()));
    }
    for cookie in &reply.cookies {
        // a cookie we cannot send must not pass silently: logout relies on clearing it
        match HeaderValue::from_str(&cookie.header_value()) {
            Ok(value) => {
                response.append_header((SET_COOKIE, value));
            }
            Err(_) => return HttpResponse::InternalServerError().finish(),
        }
    }
    match reply.body {
        Some(body) => response.body(body),
        None => response.finish(),
    }
}

fn cookie_of(req: &HttpRequest, name: &str) -> Option<String> {
    req.cookie(name).map(|c| c.value().to_string())
}

async fn login(params: web::Query<flow::LoginParams>, auth: web::Data<Authenticator>) -> HttpResponse {
    respond(flow::login(&auth, params.into_inner()).await)
}

async fn callback(req: HttpRequest, params: web::Query<CallbackParams>, auth: web::Data<Authenticator>) -> HttpResponse {
    let state = cookie_of(&req, auth.state_cookie_name());
    respond(flow::callback(&auth, params.into_inner(), state.as_deref()).await)
}

async fn logout(req: HttpRequest, form: Option<web::Form<flow::LogoutForm>>, auth: web::Data<Authenticator>) -> HttpResponse {
    let session = cookie_of(&req, auth.session_cookie_name());
    let header = req.headers().get(CSRF_HEADER).and_then(|h| h.to_str().ok());
    let field = form.as_ref().and_then(|f| f.csrf_token.as_deref());
    respond(flow::logout(&auth, session.as_deref(), header, field).await)
}

#[cfg(feature = "dev-login")]
async fn dev_login(params: web::Query<flow::DevLoginParams>, auth: web::Data<Authenticator>) -> HttpResponse {
    respond(flow::dev_login(&auth, params.account).await)
}

impl ResponseError for AuthError {
    fn status_code(&self) -> StatusCode {
        StatusCode::from_u16(self.status()).expect("valid status")
    }

    fn error_response(&self) -> HttpResponse {
        HttpResponse::build(self.status_code())
            .content_type("application/json")
            .body(self.json_body())
    }
}

impl FromRequest for AuthSession {
    type Error = actix_web::Error;
    type Future = Pin<Box<dyn Future<Output = Result<Self, Self::Error>>>>;

    fn from_request(req: &HttpRequest, _payload: &mut Payload) -> Self::Future {
        let req = req.clone();

        Box::pin(async move {
            let auth = req.app_data::<web::Data<Authenticator>>().cloned().ok_or_else(|| {
                error!("Authenticator is not registered: call Authenticator::configure on the App");
                actix_web::error::ErrorInternalServerError("Missing auth configuration")
            })?;

            let cookie = cookie_of(&req, auth.session_cookie_name());
            let header = req.headers().get(CSRF_HEADER).and_then(|h| h.to_str().ok());
            Ok(authenticate(&auth, cookie.as_deref(), is_safe_method(req.method().as_str()), header).await?)
        })
    }
}
