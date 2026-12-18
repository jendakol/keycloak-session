//! The framework-free login, callback, logout and dev-login logic. The adapters (`actix`, `axum`) only translate
//! requests into these arguments and a [`Reply`] into their own response type.

use log::{info, warn};
use serde::Deserialize;
use subtle::ConstantTimeEq;

use crate::oidc::{csrf_matches, hash_session_id, random_token, sanitize_return_to, LoginError, StateParts, STATE_COOKIE_TTL};
use crate::session::{find_session, NewSession};
use crate::store::{StoreError, StoredSession};
use crate::Authenticator;

/// A `Set-Cookie` to send. The values are tokens, so nothing needs escaping.
pub(crate) struct SetCookie {
    name: String,
    value: String,
    path: String,
    secure: bool,
    max_age: i64,
}

impl SetCookie {
    pub(crate) fn header_value(&self) -> String {
        format!(
            "{}={}; Path={}; Max-Age={}; HttpOnly; SameSite=Lax{}",
            self.name,
            self.value,
            self.path,
            self.max_age,
            if self.secure { "; Secure" } else { "" }
        )
    }
}

/// What a handler answers, independent of the web framework.
pub(crate) struct Reply {
    pub status: u16,
    pub location: Option<String>,
    pub cookies: Vec<SetCookie>,
    pub body: Option<&'static str>,
}

impl Reply {
    fn status(status: u16) -> Self {
        Reply {
            status,
            location: None,
            cookies: Vec::new(),
            body: None,
        }
    }

    fn text(status: u16, body: &'static str) -> Self {
        Reply {
            body: Some(body),
            ..Reply::status(status)
        }
    }

    fn redirect(to: impl Into<String>) -> Self {
        Reply {
            location: Some(to.into()),
            ..Reply::status(302)
        }
    }

    fn with_cookie(mut self, cookie: SetCookie) -> Self {
        self.cookies.push(cookie);
        self
    }
}

fn login_error(auth: &Authenticator, error: LoginError, clear_state: Option<SetCookie>) -> Reply {
    let mut reply = Reply::redirect(format!("{}?error={}", auth.config().login_path, error.code()));
    reply.cookies.extend(clear_state);
    reply
}

fn state_cookie(auth: &Authenticator, value: String, max_age: i64) -> SetCookie {
    SetCookie {
        name: auth.state_cookie_name().to_string(),
        value,
        path: auth.state_cookie_path().to_string(),
        secure: auth.secure_cookies(),
        max_age,
    }
}

fn session_cookie(auth: &Authenticator, value: String, max_age: i64) -> SetCookie {
    SetCookie {
        name: auth.session_cookie_name().to_string(),
        value,
        path: "/".to_string(),
        secure: auth.secure_cookies(),
        max_age,
    }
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

fn session_response(auth: &Authenticator, id: String, return_to: Option<String>) -> Reply {
    Reply::redirect(return_to.unwrap_or_else(|| auth.config().after_login_path.clone()))
        .with_cookie(session_cookie(auth, id, auth.session_ttl().num_seconds()))
        .with_cookie(state_cookie(auth, String::new(), 0))
}

/// `?return_url=<local path>`: where to land after the login. Anything but a local path is ignored.
#[derive(Deserialize, Default)]
pub(crate) struct LoginParams {
    pub return_url: Option<String>,
}

pub(crate) async fn login(auth: &Authenticator, params: LoginParams) -> Reply {
    if !auth.is_enabled() {
        return Reply::text(503, "Login is not configured");
    }

    let return_to = params.return_url.as_deref().and_then(sanitize_return_to);
    match auth.oidc().authorize(return_to.as_deref()).await {
        Ok(redirect_to) => {
            let max_age = STATE_COOKIE_TTL.as_secs() as i64;
            Reply::redirect(redirect_to.url.as_str()).with_cookie(state_cookie(auth, auth.oidc().sign(&redirect_to.cookie_value), max_age))
        }
        Err(_) => Reply::text(503, "Identity provider is not available"),
    }
}

#[derive(Deserialize)]
pub(crate) struct CallbackParams {
    code: Option<String>,
    state: Option<String>,
    error: Option<String>,
}

pub(crate) async fn callback(auth: &Authenticator, params: CallbackParams, state_cookie_value: Option<&str>) -> Reply {
    let clear = Some(state_cookie(auth, String::new(), 0));

    if !auth.is_enabled() {
        return login_error(auth, LoginError::Failed, clear);
    }
    // The signature and age are checked first: forged or stale cookies must not reach the state record or Keycloak
    let cookie = state_cookie_value.and_then(|value| auth.oidc().open_state_cookie(value));
    let state_matches = match (&params.state, &cookie) {
        (Some(state), Some(parts)) => bool::from(parts.state.as_bytes().ct_eq(state.as_bytes())),
        _ => false,
    };
    // Only an answer to our own login may end it: a forged link must not clear the state cookie
    let (
        true,
        Some(state),
        Some(StateParts {
            nonce,
            verifier,
            return_to,
            ..
        }),
    ) = (state_matches, &params.state, cookie)
    else {
        warn!("Login callback with an invalid state");
        return login_error(auth, LoginError::Failed, None);
    };

    if let Some(error) = &params.error {
        let shown: String = error.chars().take(64).collect();
        info!("Identity provider returned error {:?}", shown);
        let kind = if error == "access_denied" {
            LoginError::Denied
        } else {
            LoginError::Failed
        };
        return login_error(auth, kind, clear);
    }
    let Some(code) = &params.code else {
        return login_error(auth, LoginError::Failed, clear);
    };
    if !auth.oidc().consume_state(state) {
        warn!("Login callback with a reused state");
        return login_error(auth, LoginError::Failed, clear);
    }

    let verified = match auth.oidc().finish_login(code.clone(), verifier, nonce).await {
        Ok(v) => v,
        Err(e) => return login_error(auth, e, clear),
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
            return login_error(auth, LoginError::Failed, clear);
        }
    };

    match start_session(auth, account_id, Some(verified.id_token)).await {
        Ok(session) => {
            info!("Account {} logged in (sub {})", account_id, verified.sub);
            session_response(auth, session.id, return_to)
        }
        Err(e) => {
            warn!("Could not store the session: {}", e);
            login_error(auth, LoginError::Failed, clear)
        }
    }
}

/// 500 that still clears the cookie: the session row may stay valid until it expires.
fn clear_session_error(auth: &Authenticator) -> Reply {
    Reply::status(500).with_cookie(session_cookie(auth, String::new(), 0))
}

/// The CSRF token comes in the `X-CSRF-Token` header or the `csrf_token` form field.
#[derive(Deserialize)]
pub(crate) struct LogoutForm {
    pub csrf_token: Option<String>,
}

pub(crate) async fn logout(
    auth: &Authenticator,
    session_cookie_value: Option<&str>,
    csrf_header: Option<&str>,
    csrf_field: Option<&str>,
) -> Reply {
    let session = match find_session(auth, session_cookie_value).await {
        Ok(session) => session,
        Err(e) => {
            warn!("Could not look up the session on logout: {}", e);
            return clear_session_error(auth);
        }
    };

    let mut id_token = None;
    if let Some(session) = session {
        if !csrf_matches(&session.csrf_token, csrf_header.or(csrf_field)) {
            return Reply::text(403, "Invalid CSRF token");
        }

        if let Err(e) = auth.store().delete_session(&session.id_hash).await {
            warn!("Could not delete the session: {}", e);
            return clear_session_error(auth);
        }
        info!("Account {} logged out", session.account_id);
        id_token = session.id_token;
    }

    let end_session = match &id_token {
        Some(token) if auth.is_enabled() => auth.oidc().end_session_url(Some(token)).await,
        _ => None,
    };
    let target = end_session.map_or_else(|| auth.config().login_path.clone(), |u| u.to_string());

    Reply::redirect(target).with_cookie(session_cookie(auth, String::new(), 0))
}

#[cfg(feature = "dev-login")]
#[derive(Deserialize)]
pub(crate) struct DevLoginParams {
    pub account: i64,
}

/// Debug login: only with the `dev-login` feature AND `Environment::Local`.
#[cfg(feature = "dev-login")]
pub(crate) async fn dev_login(auth: &Authenticator, account: i64) -> Reply {
    if auth.config().environment != crate::Environment::Local {
        return Reply::status(404);
    }

    match auth.store().account_exists(account).await {
        Ok(true) => match start_session(auth, account, None).await {
            Ok(session) => {
                warn!("Dev login as account {}", account);
                session_response(auth, session.id, None)
            }
            Err(e) => {
                warn!("Could not store the session: {}", e);
                Reply::status(500)
            }
        },
        Ok(false) => Reply::status(404),
        Err(_) => Reply::status(500),
    }
}

#[cfg(test)]
mod tests {
    use super::SetCookie;

    fn cookie(secure: bool) -> SetCookie {
        SetCookie {
            name: "n".into(),
            value: "v".into(),
            path: "/auth".into(),
            secure,
            max_age: 60,
        }
    }

    #[test]
    fn header_value_has_every_attribute() {
        assert_eq!(
            cookie(true).header_value(),
            "n=v; Path=/auth; Max-Age=60; HttpOnly; SameSite=Lax; Secure"
        );
        assert_eq!(cookie(false).header_value(), "n=v; Path=/auth; Max-Age=60; HttpOnly; SameSite=Lax");
    }
}
