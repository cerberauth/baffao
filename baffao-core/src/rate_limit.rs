//! Fixed-window rate limiting on top of [`KvStore`].

use std::sync::Arc;
use std::time::Duration;

use serde::Deserialize;

use crate::crypto::id_hash;
use crate::error::Result;
use crate::store::KvStore;

/// A limit: at most `limit` requests per `window_secs`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RateLimit {
    /// Maximum number of requests per window (0 disables the limit).
    pub limit: u64,
    /// Window length in seconds.
    pub window_secs: u64,
}

impl RateLimit {
    /// Creates a limit.
    pub const fn new(limit: u64, window_secs: u64) -> Self {
        Self { limit, window_secs }
    }
}

/// Rate limiter. Counters live in the [`KvStore`], so they are shared between instances
/// when a shared store is used.
#[derive(Clone)]
pub struct RateLimiter {
    store: Arc<dyn KvStore>,
}

impl std::fmt::Debug for RateLimiter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RateLimiter").finish_non_exhaustive()
    }
}

impl RateLimiter {
    /// Creates a limiter.
    pub fn new(store: Arc<dyn KvStore>) -> Self {
        Self { store }
    }

    /// Counts one request for `key` in `bucket`. Returns `false` if the limit is exceeded.
    /// The key is hashed before use, so it may be a session id or an IP address.
    pub async fn check(&self, bucket: &str, key: &str, limit: RateLimit) -> Result<bool> {
        if limit.limit == 0 || limit.window_secs == 0 {
            return Ok(true);
        }
        let window = time::OffsetDateTime::now_utc().unix_timestamp() as u64 / limit.window_secs;
        let k = format!("rl:{bucket}:{}:{window}", id_hash(key));
        let count = self.store.increment(&k, Duration::from_secs(limit.window_secs)).await?;
        Ok(count <= limit.limit)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::MemoryStore;

    #[tokio::test]
    async fn limits_per_key() {
        let rl = RateLimiter::new(Arc::new(MemoryStore::new(100)));
        let l = RateLimit::new(2, 60);
        assert!(rl.check("login", "1.2.3.4", l).await.unwrap());
        assert!(rl.check("login", "1.2.3.4", l).await.unwrap());
        assert!(!rl.check("login", "1.2.3.4", l).await.unwrap());
        assert!(rl.check("login", "5.6.7.8", l).await.unwrap());
        assert!(rl.check("token", "1.2.3.4", l).await.unwrap());
        assert!(rl.check("x", "k", RateLimit::new(0, 60)).await.unwrap());
    }
}
