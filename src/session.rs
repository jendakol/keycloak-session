//! The session lookup, the CSRF check and the error type behind the framework extractors.

use std::fmt;

use log::{debug, warn};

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

impl AuthError {
    pub(crate) fn status(self) -> u16 {
        match self {
            AuthError::Unauthenticated => 401,
            AuthError::CsrfInvalid => 403,
            AuthError::Internal => 500,
        }
    }

    /// The JSON body: `{"code": "..."}`.
    pub(crate) fn json_body(self) -> String {
        serde_json::json!({ "code": self.code() }).to_string()
    }
}

/// None without a cookie or a valid session; a store failure is an error, never "no session".
pub(crate) async fn find_session(auth: &Authenticator, session_cookie: Option<&str>) -> Result<Option<StoredSession>, StoreError> {
    let Some(cookie) = session_cookie else {
        return Ok(None);
    };
    let session = auth.store().find_valid_session(&hash_session_id(cookie)).await?;
    // The store should filter expired sessions; checked again to fail closed
    Ok(session.filter(|s| s.expires_at > chrono::Utc::now()))
}

/// The one authentication path for every framework: for unsafe methods the CSRF header must match as well.
pub(crate) async fn authenticate(
    auth: &Authenticator,
    session_cookie: Option<&str>,
    safe_method: bool,
    csrf_header: Option<&str>,
) -> Result<AuthSession, AuthError> {
    let session = match find_session(auth, session_cookie).await {
        Ok(session) => session.ok_or(AuthError::Unauthenticated)?,
        Err(e) => {
            warn!("Could not look up the session: {}", e);
            return Err(AuthError::Internal);
        }
    };

    if !safe_method && !csrf_matches(&session.csrf_token, csrf_header) {
        debug!("CSRF token mismatch for account {}", session.account_id);
        return Err(AuthError::CsrfInvalid);
    }

    Ok(AuthSession {
        account_id: session.account_id,
        csrf_token: session.csrf_token,
    })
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
