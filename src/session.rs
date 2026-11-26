//! The session extractor and its error responses.

use std::fmt;
use std::future::Future;
use std::pin::Pin;

use actix_web::dev::Payload;
use actix_web::http::{Method, StatusCode};
use actix_web::{web, FromRequest, HttpRequest, HttpResponse, ResponseError};
use log::{debug, error, warn};
use serde::Serialize;

use crate::oidc::{csrf_matches, hash_session_id};
use crate::store::{StoreError, StoredSession};
use crate::Authenticator;

/// The SPA sends the CSRF token (from its session info endpoint) in this header on unsafe methods.
pub const CSRF_HEADER: &str = "X-CSRF-Token";

/// A freshly created session: the raw id for the cookie and its CSRF token.
pub struct NewSession {
    pub id: String,
    #[cfg_attr(not(any(test, feature = "test-support")), allow(dead_code))]
    pub csrf_token: String,
}

impl fmt::Debug for NewSession {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("NewSession { .. }")
    }
}

/// A request authenticated by the session cookie; for unsafe methods the CSRF header was checked too.
#[derive(Clone)]
pub struct AuthSession {
    pub account_id: i64,
    /// Hand it to the SPA (e.g. in a `/me` endpoint with `Cache-Control: no-store`).
    pub csrf_token: String,
}

// Hand-written so the CSRF token never gets into the (frequent) debug logs.
impl fmt::Debug for AuthSession {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "AuthSession(account {})", self.account_id)
    }
}

/// JSON `{"code": "unauthenticated"}` (401), `{"code": "csrf_invalid"}` (403) or `{"code": "internal_error"}` (500).
/// CSRF failures are 403 so that a SPA redirecting to login on 401 does not loop.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum AuthError {
    #[error("{}", self.code())]
    Unauthenticated,
    #[error("{}", self.code())]
    CsrfInvalid,
    /// The store failed; not reported as 401, so a database outage does not log the SPA out.
    #[error("{}", self.code())]
    Internal,
}

impl AuthError {
    pub fn code(self) -> &'static str {
        match self {
            AuthError::Unauthenticated => "unauthenticated",
            AuthError::CsrfInvalid => "csrf_invalid",
            AuthError::Internal => "internal_error",
        }
    }
}

#[derive(Serialize)]
struct Body {
    code: &'static str,
}

impl ResponseError for AuthError {
    fn status_code(&self) -> StatusCode {
        match self {
            AuthError::Unauthenticated => StatusCode::UNAUTHORIZED,
            AuthError::CsrfInvalid => StatusCode::FORBIDDEN,
            AuthError::Internal => StatusCode::INTERNAL_SERVER_ERROR,
        }
    }

    fn error_response(&self) -> HttpResponse {
        HttpResponse::build(self.status_code()).json(Body { code: self.code() })
    }
}

fn is_safe_method(method: &Method) -> bool {
    matches!(*method, Method::GET | Method::HEAD | Method::OPTIONS)
}

/// None without a cookie or a valid session; a store failure is an error, never "no session".
pub(crate) async fn find_session(req: &HttpRequest, auth: &Authenticator) -> Result<Option<StoredSession>, StoreError> {
    let Some(cookie) = req.cookie(auth.session_cookie_name()) else {
        return Ok(None);
    };
    let session = auth.store().find_valid_session(&hash_session_id(cookie.value())).await?;
    // The store should filter expired sessions; checked again to fail closed
    Ok(session.filter(|s| s.expires_at > chrono::Utc::now()))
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

            let session = match find_session(&req, &auth).await {
                Ok(session) => session.ok_or(AuthError::Unauthenticated)?,
                Err(e) => {
                    warn!("Could not look up the session: {}", e);
                    return Err(AuthError::Internal.into());
                }
            };

            if !is_safe_method(req.method()) {
                let header = req.headers().get(CSRF_HEADER).and_then(|h| h.to_str().ok());
                if !csrf_matches(&session.csrf_token, header) {
                    debug!("CSRF token mismatch for account {}", session.account_id);
                    return Err(AuthError::CsrfInvalid.into());
                }
            }

            Ok(AuthSession {
                account_id: session.account_id,
                csrf_token: session.csrf_token,
            })
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn display_is_the_code() {
        for e in [AuthError::Unauthenticated, AuthError::CsrfInvalid, AuthError::Internal] {
            assert_eq!(e.to_string(), e.code());
        }
    }
}
