//! Login, callback, logout and the optional dev-login endpoints.

use actix_web::cookie::time::Duration as CookieDuration;
use actix_web::cookie::{Cookie, SameSite};
use actix_web::http::header::LOCATION;
use actix_web::{guard, web, HttpRequest, HttpResponse};
use log::{info, warn};
use serde::Deserialize;
use subtle::ConstantTimeEq;

use crate::oidc::{csrf_matches, hash_session_id, random_token, LoginError, STATE_COOKIE_TTL};
use crate::session::{find_session, NewSession, CSRF_HEADER};
use crate::store::{StoreError, StoredSession};
use crate::Authenticator;

/// Method guards on the resource (like the route macros): other methods fall through to later services.
pub(crate) fn register(cfg: &mut web::ServiceConfig, prefix: &str) {
    cfg.service(web::resource(format!("{prefix}/login")).guard(guard::Get()).to(login))
        .service(web::resource(format!("{prefix}/callback")).guard(guard::Get()).to(callback))
        .service(web::resource(format!("{prefix}/logout")).guard(guard::Post()).to(logout));

    #[cfg(feature = "dev-login")]
    cfg.service(web::resource(format!("{prefix}/dev-login")).guard(guard::Get()).to(dev_login));
}

fn redirect(to: &str) -> HttpResponse {
    HttpResponse::Found().insert_header((LOCATION, to)).finish()
}

fn login_error(auth: &Authenticator, error: LoginError, clear_state: Option<Cookie<'static>>) -> HttpResponse {
    let mut response = redirect(&format!("{}?error={}", auth.config().login_path, error.code()));
    if let Some(clear) = clear_state {
        let _ = response.add_cookie(&clear);
    }
    response
}

fn state_cookie(auth: &Authenticator, value: String, max_age: CookieDuration) -> Cookie<'static> {
    Cookie::build(auth.state_cookie_name().to_string(), value)
        .path(auth.state_cookie_path().to_string())
        .http_only(true)
        .secure(auth.secure_cookies())
        .same_site(SameSite::Lax)
        .max_age(max_age)
        .finish()
}

fn session_cookie(auth: &Authenticator, value: String, max_age: CookieDuration) -> Cookie<'static> {
    Cookie::build(auth.session_cookie_name().to_string(), value)
        .path("/")
        .http_only(true)
        .secure(auth.secure_cookies())
        .same_site(SameSite::Lax)
        .max_age(max_age)
        .finish()
}

/// Stores a new session and returns the raw id for the cookie and the CSRF token.
pub(crate) async fn start_session(auth: &Authenticator, account_id: i64, id_token: Option<String>) -> Result<NewSession, StoreError> {
    let id = random_token();
    let csrf_token = random_token();
    let session = StoredSession {
        id_hash: hash_session_id(&id),
        account_id,
        csrf_token: csrf_token.clone(),
        id_token,
        expires_at: chrono::Utc::now() + auth.session_ttl(),
    };

    auth.store().create_session(session).await?;
    Ok(NewSession { id, csrf_token })
}

fn session_response(auth: &Authenticator, id: String) -> HttpResponse {
    let ttl = CookieDuration::seconds(auth.session_ttl().num_seconds());
    let mut response = redirect(&auth.config().after_login_path);
    let _ = response.add_cookie(&session_cookie(auth, id, ttl));
    let _ = response.add_cookie(&state_cookie(auth, String::new(), CookieDuration::ZERO));
    response
}

async fn login(auth: web::Data<Authenticator>) -> HttpResponse {
    if !auth.is_enabled() {
        return HttpResponse::ServiceUnavailable().body("Login is not configured");
    }

    match auth.oidc().authorize().await {
        Ok(redirect_to) => {
            let max_age = CookieDuration::seconds(STATE_COOKIE_TTL.as_secs() as i64);
            let mut response = redirect(redirect_to.url.as_str());
            let _ = response.add_cookie(&state_cookie(&auth, auth.oidc().sign(&redirect_to.cookie_value), max_age));
            response
        }
        Err(_) => HttpResponse::ServiceUnavailable().body("Identity provider is not available"),
    }
}

#[derive(Deserialize)]
struct CallbackParams {
    code: Option<String>,
    state: Option<String>,
    error: Option<String>,
}

async fn callback(req: HttpRequest, params: web::Query<CallbackParams>, auth: web::Data<Authenticator>) -> HttpResponse {
    let clear = Some(state_cookie(&auth, String::new(), CookieDuration::ZERO));

    if !auth.is_enabled() {
        return login_error(&auth, LoginError::Failed, clear);
    }
    // The signature and age are checked first: forged or stale cookies must not reach the state record or Keycloak
    let cookie = req
        .cookie(auth.state_cookie_name())
        .and_then(|c| auth.oidc().open_state_cookie(c.value()));
    let state_matches = match (&params.state, &cookie) {
        (Some(state), Some([cookie_state, ..])) => bool::from(cookie_state.as_bytes().ct_eq(state.as_bytes())),
        _ => false,
    };
    // Only an answer to our own login may end it: a forged link must not clear the state cookie
    let (true, Some(state), Some([_, nonce, verifier])) = (state_matches, &params.state, &cookie) else {
        warn!("Login callback with an invalid state");
        return login_error(&auth, LoginError::Failed, None);
    };

    if let Some(error) = &params.error {
        let shown: String = error.chars().take(64).collect();
        info!("Identity provider returned error {:?}", shown);
        let kind = if error == "access_denied" {
            LoginError::Denied
        } else {
            LoginError::Failed
        };
        return login_error(&auth, kind, clear);
    }
    let Some(code) = &params.code else {
        return login_error(&auth, LoginError::Failed, clear);
    };
    if !auth.oidc().consume_state(state) {
        warn!("Login callback with a reused state");
        return login_error(&auth, LoginError::Failed, clear);
    }

    let verified = match auth.oidc().finish_login(code.clone(), verifier.clone(), nonce.clone()).await {
        Ok(v) => v,
        Err(e) => return login_error(&auth, e, clear),
    };

    let account_id = match auth
        .store()
        .find_or_create_account(&verified.sub, verified.preferred_username.as_deref())
        .await
    {
        Ok((account_id, created)) => {
            if created {
                info!("Account {} created (sub {})", account_id, verified.sub);
            }
            account_id
        }
        Err(e) => {
            warn!("Could not find or create the account: {}", e);
            return login_error(&auth, LoginError::Failed, clear);
        }
    };

    match start_session(&auth, account_id, Some(verified.id_token)).await {
        Ok(session) => {
            info!("Account {} logged in (sub {})", account_id, verified.sub);
            session_response(&auth, session.id)
        }
        Err(e) => {
            warn!("Could not store the session: {}", e);
            login_error(&auth, LoginError::Failed, clear)
        }
    }
}

/// 500 that still clears the cookie: the session row may stay valid until it expires.
fn clear_session_error(auth: &Authenticator) -> HttpResponse {
    let mut response = HttpResponse::InternalServerError().finish();
    let _ = response.add_cookie(&session_cookie(auth, String::new(), CookieDuration::ZERO));
    response
}

#[derive(Deserialize)]
struct LogoutForm {
    csrf_token: Option<String>,
}

/// Accepts the CSRF token in the `X-CSRF-Token` header or the `csrf_token` form field.
async fn logout(req: HttpRequest, form: Option<web::Form<LogoutForm>>, auth: web::Data<Authenticator>) -> HttpResponse {
    let session = match find_session(&req, &auth).await {
        Ok(session) => session,
        Err(e) => {
            warn!("Could not look up the session on logout: {}", e);
            return clear_session_error(&auth);
        }
    };

    let mut id_token = None;
    if let Some(session) = session {
        let header = req.headers().get(CSRF_HEADER).and_then(|h| h.to_str().ok());
        let field = form.as_ref().and_then(|f| f.csrf_token.as_deref());
        if !csrf_matches(&session.csrf_token, header.or(field)) {
            return HttpResponse::Forbidden().body("Invalid CSRF token");
        }

        if let Err(e) = auth.store().delete_session(&session.id_hash).await {
            warn!("Could not delete the session: {}", e);
            return clear_session_error(&auth);
        }
        info!("Account {} logged out", session.account_id);
        id_token = session.id_token;
    }

    let end_session = match &id_token {
        Some(token) if auth.is_enabled() => auth.oidc().end_session_url(Some(token)).await,
        _ => None,
    };
    let target = end_session.map_or_else(|| auth.config().login_path.clone(), |u| u.to_string());

    let mut response = redirect(&target);
    let _ = response.add_cookie(&session_cookie(&auth, String::new(), CookieDuration::ZERO));
    response
}

#[cfg(feature = "dev-login")]
#[derive(Deserialize)]
struct DevLoginParams {
    account: i64,
}

/// Debug login: only with the `dev-login` feature AND `Environment::Local`.
#[cfg(feature = "dev-login")]
async fn dev_login(params: web::Query<DevLoginParams>, auth: web::Data<Authenticator>) -> HttpResponse {
    if auth.config().environment != crate::Environment::Local {
        return HttpResponse::NotFound().finish();
    }

    match auth.store().account_exists(params.account).await {
        Ok(true) => match start_session(&auth, params.account, None).await {
            Ok(session) => {
                warn!("Dev login as account {}", params.account);
                session_response(&auth, session.id)
            }
            Err(e) => {
                warn!("Could not store the session: {}", e);
                HttpResponse::InternalServerError().finish()
            }
        },
        Ok(false) => HttpResponse::NotFound().finish(),
        Err(_) => HttpResponse::InternalServerError().finish(),
    }
}
