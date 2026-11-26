//! Persistence of accounts and sessions, implemented by the application.

use async_trait::async_trait;
use chrono::{DateTime, Utc};

use std::error::Error;
use std::fmt;

/// Any store failure. `Display` prints the whole `source()` chain.
pub struct StoreError(Box<dyn Error + Send + Sync>);

impl StoreError {
    pub fn into_inner(self) -> Box<dyn Error + Send + Sync> {
        self.0
    }
}

impl<E: Into<Box<dyn Error + Send + Sync>>> From<E> for StoreError {
    fn from(e: E) -> Self {
        StoreError(e.into())
    }
}

impl fmt::Display for StoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)?;
        let mut source = self.0.source();
        while let Some(e) = source {
            write!(f, ": {e}")?;
            source = e.source();
        }
        Ok(())
    }
}

impl fmt::Debug for StoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}

/// A server-side session. The raw session id lives only in the cookie; the store keeps its sha256 hex hash.
#[derive(Clone)]
pub struct StoredSession {
    pub id_hash: String,
    pub account_id: i64,
    pub csrf_token: String,
    /// Kept as the logout `id_token_hint`; None for dev-login sessions.
    pub id_token: Option<String>,
    pub expires_at: DateTime<Utc>,
}

#[async_trait]
pub trait AuthStore: Send + Sync + 'static {
    /// Finds the account by the OIDC `sub` (issuer-scoped, stable), creating it on the first login.
    /// `preferred_username` is informational only (trimmed, non-empty); never look accounts up by it.
    /// Returns the account id and whether it was created.
    async fn find_or_create_account(&self, sub: &str, preferred_username: Option<&str>) -> Result<(i64, bool), StoreError>;

    /// Used by the dev-login only; the default refuses every account.
    async fn account_exists(&self, _account_id: i64) -> Result<bool, StoreError> {
        Ok(false)
    }

    /// Stores a new session. A good place to purge expired ones.
    async fn create_session(&self, session: StoredSession) -> Result<(), StoreError>;

    /// The session with this hash, unless it has expired.
    async fn find_valid_session(&self, id_hash: &str) -> Result<Option<StoredSession>, StoreError>;

    async fn delete_session(&self, id_hash: &str) -> Result<(), StoreError>;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Debug)]
    struct Outer(std::io::Error);

    impl fmt::Display for Outer {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("query failed")
        }
    }

    impl Error for Outer {
        fn source(&self) -> Option<&(dyn Error + 'static)> {
            Some(&self.0)
        }
    }

    #[test]
    fn display_includes_the_source_chain() {
        let e = StoreError::from(Outer(std::io::Error::other("connection reset")));
        assert_eq!(e.to_string(), "query failed: connection reset");
    }
}
