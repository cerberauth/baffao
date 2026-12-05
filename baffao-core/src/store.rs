//! TTL key/value storage.
//!
//! Every piece of server-side state (sessions, login transactions, refresh locks,
//! rate-limit counters, replay caches) goes through [`KvStore`]. Values are opaque bytes;
//! anything sensitive is encrypted by the caller before it reaches the store.

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::Duration;

use time::OffsetDateTime;

use crate::error::{Error, Result};
use crate::MaybeSendSync;

/// Key/value store with per-entry TTL. Every entry MUST have a TTL.
#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
pub trait KvStore: MaybeSendSync {
    /// Reads a value.
    async fn get(&self, key: &str) -> Result<Option<Vec<u8>>>;
    /// Writes a value with a TTL, replacing any previous value.
    async fn set(&self, key: &str, value: Vec<u8>, ttl: Duration) -> Result<()>;
    /// Atomically reads and deletes a value (single-use semantics).
    async fn take(&self, key: &str) -> Result<Option<Vec<u8>>>;
    /// Deletes a value.
    async fn delete(&self, key: &str) -> Result<()>;
    /// Writes the value only if the key does not exist. Returns `true` if written.
    async fn set_if_absent(&self, key: &str, value: Vec<u8>, ttl: Duration) -> Result<bool>;
    /// Deletes the key only if its value equals `expected`. Returns `true` if deleted.
    async fn delete_if_equals(&self, key: &str, expected: &[u8]) -> Result<bool>;
    /// Increments a counter, creating it with the given TTL. Returns the new value.
    async fn increment(&self, key: &str, ttl: Duration) -> Result<u64>;
}

struct Entry {
    value: Vec<u8>,
    expires_at: OffsetDateTime,
}

/// In-memory [`KvStore`] with TTL expiry and a hard entry limit.
///
/// Suitable for development and single-instance deployments; state is lost on restart
/// and is not shared between instances. When full (after purging expired entries) new
/// keys are rejected rather than evicting live sessions.
pub struct MemoryStore {
    entries: Mutex<HashMap<String, Entry>>,
    max_entries: usize,
}

impl std::fmt::Debug for MemoryStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MemoryStore").field("max_entries", &self.max_entries).finish_non_exhaustive()
    }
}

impl Default for MemoryStore {
    fn default() -> Self {
        Self::new(100_000)
    }
}

fn expiry(ttl: Duration) -> OffsetDateTime {
    OffsetDateTime::now_utc() + time::Duration::try_from(ttl).unwrap_or(time::Duration::days(365))
}

impl MemoryStore {
    /// Creates a store holding at most `max_entries` live entries.
    pub fn new(max_entries: usize) -> Self {
        Self { entries: Mutex::new(HashMap::new()), max_entries: max_entries.max(1) }
    }

    /// Number of stored (possibly expired) entries.
    pub fn len(&self) -> usize {
        self.entries.lock().expect("lock").len()
    }

    /// Whether the store is empty.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Removes expired entries.
    pub fn purge_expired(&self) {
        let now = OffsetDateTime::now_utc();
        self.entries.lock().expect("lock").retain(|_, e| e.expires_at > now);
    }

    fn ensure_capacity(&self, map: &mut HashMap<String, Entry>, key: &str) -> Result<()> {
        if map.contains_key(key) || map.len() < self.max_entries {
            return Ok(());
        }
        let now = OffsetDateTime::now_utc();
        map.retain(|_, e| e.expires_at > now);
        if map.len() >= self.max_entries {
            return Err(Error::Storage("in-memory store is full".into()));
        }
        Ok(())
    }

    fn live<'a>(map: &'a HashMap<String, Entry>, key: &str) -> Option<&'a Entry> {
        map.get(key).filter(|e| e.expires_at > OffsetDateTime::now_utc())
    }
}

#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
impl KvStore for MemoryStore {
    async fn get(&self, key: &str) -> Result<Option<Vec<u8>>> {
        let map = self.entries.lock().expect("lock");
        Ok(Self::live(&map, key).map(|e| e.value.clone()))
    }

    async fn set(&self, key: &str, value: Vec<u8>, ttl: Duration) -> Result<()> {
        let mut map = self.entries.lock().expect("lock");
        self.ensure_capacity(&mut map, key)?;
        map.insert(key.to_owned(), Entry { value, expires_at: expiry(ttl) });
        Ok(())
    }

    async fn take(&self, key: &str) -> Result<Option<Vec<u8>>> {
        let mut map = self.entries.lock().expect("lock");
        Ok(map.remove(key).filter(|e| e.expires_at > OffsetDateTime::now_utc()).map(|e| e.value))
    }

    async fn delete(&self, key: &str) -> Result<()> {
        self.entries.lock().expect("lock").remove(key);
        Ok(())
    }

    async fn set_if_absent(&self, key: &str, value: Vec<u8>, ttl: Duration) -> Result<bool> {
        let mut map = self.entries.lock().expect("lock");
        if Self::live(&map, key).is_some() {
            return Ok(false);
        }
        self.ensure_capacity(&mut map, key)?;
        map.insert(key.to_owned(), Entry { value, expires_at: expiry(ttl) });
        Ok(true)
    }

    async fn delete_if_equals(&self, key: &str, expected: &[u8]) -> Result<bool> {
        let mut map = self.entries.lock().expect("lock");
        if Self::live(&map, key).is_some_and(|e| e.value == expected) {
            map.remove(key);
            return Ok(true);
        }
        Ok(false)
    }

    async fn increment(&self, key: &str, ttl: Duration) -> Result<u64> {
        let mut map = self.entries.lock().expect("lock");
        let current = Self::live(&map, key).map(|e| {
            let n = <[u8; 8]>::try_from(e.value.as_slice()).map(u64::from_be_bytes).unwrap_or(0);
            (n, e.expires_at)
        });
        let (next, expires_at) = match current {
            Some((n, exp)) => (n.saturating_add(1), exp),
            None => {
                self.ensure_capacity(&mut map, key)?;
                (1, expiry(ttl))
            }
        };
        map.insert(key.to_owned(), Entry { value: next.to_be_bytes().to_vec(), expires_at });
        Ok(next)
    }
}

#[cfg(feature = "redis")]
pub use self::redis_store::RedisStore;

#[cfg(feature = "redis")]
mod redis_store {
    use std::time::Duration;

    use redis::aio::ConnectionManager;
    use redis::{AsyncCommands, Script};

    use super::KvStore;
    use crate::error::{Error, Result};

    fn err(e: redis::RedisError) -> Error {
        Error::Storage(e.to_string())
    }

    fn ttl_ms(ttl: Duration) -> u64 {
        (ttl.as_millis() as u64).max(1)
    }

    /// Redis-backed [`KvStore`], shared between backend instances.
    ///
    /// Requires Redis ≥ 6.2 (`GETDEL`). Keys are namespaced with a prefix.
    #[derive(Clone)]
    pub struct RedisStore {
        conn: ConnectionManager,
        prefix: String,
    }

    impl std::fmt::Debug for RedisStore {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.debug_struct("RedisStore").field("prefix", &self.prefix).finish_non_exhaustive()
        }
    }

    impl RedisStore {
        /// Connects to Redis (`redis://` or `rediss://` URL).
        pub async fn connect(url: &str, prefix: impl Into<String>) -> Result<Self> {
            let client = redis::Client::open(url).map_err(err)?;
            let conn = ConnectionManager::new(client).await.map_err(err)?;
            Ok(Self { conn, prefix: prefix.into() })
        }

        fn key(&self, key: &str) -> String {
            format!("{}{}", self.prefix, key)
        }

        /// Pings the server.
        pub async fn ping(&self) -> Result<()> {
            let mut c = self.conn.clone();
            redis::cmd("PING").query_async::<String>(&mut c).await.map(|_| ()).map_err(err)
        }
    }

    #[async_trait::async_trait]
    impl KvStore for RedisStore {
        async fn get(&self, key: &str) -> Result<Option<Vec<u8>>> {
            let mut c = self.conn.clone();
            c.get(self.key(key)).await.map_err(err)
        }

        async fn set(&self, key: &str, value: Vec<u8>, ttl: Duration) -> Result<()> {
            let mut c = self.conn.clone();
            redis::cmd("SET")
                .arg(self.key(key))
                .arg(value)
                .arg("PX")
                .arg(ttl_ms(ttl))
                .query_async::<()>(&mut c)
                .await
                .map_err(err)
        }

        async fn take(&self, key: &str) -> Result<Option<Vec<u8>>> {
            let mut c = self.conn.clone();
            redis::cmd("GETDEL").arg(self.key(key)).query_async(&mut c).await.map_err(err)
        }

        async fn delete(&self, key: &str) -> Result<()> {
            let mut c = self.conn.clone();
            c.del::<_, ()>(self.key(key)).await.map_err(err)
        }

        async fn set_if_absent(&self, key: &str, value: Vec<u8>, ttl: Duration) -> Result<bool> {
            let mut c = self.conn.clone();
            let res: Option<String> = redis::cmd("SET")
                .arg(self.key(key))
                .arg(value)
                .arg("NX")
                .arg("PX")
                .arg(ttl_ms(ttl))
                .query_async(&mut c)
                .await
                .map_err(err)?;
            Ok(res.is_some())
        }

        async fn delete_if_equals(&self, key: &str, expected: &[u8]) -> Result<bool> {
            let script = Script::new(
                "if redis.call('GET', KEYS[1]) == ARGV[1] then return redis.call('DEL', KEYS[1]) else return 0 end",
            );
            let mut c = self.conn.clone();
            let n: i64 = script.key(self.key(key)).arg(expected).invoke_async(&mut c).await.map_err(err)?;
            Ok(n == 1)
        }

        async fn increment(&self, key: &str, ttl: Duration) -> Result<u64> {
            let script = Script::new(
                "local v = redis.call('INCR', KEYS[1]) if v == 1 then redis.call('PEXPIRE', KEYS[1], ARGV[1]) end return v",
            );
            let mut c = self.conn.clone();
            let n: i64 = script.key(self.key(key)).arg(ttl_ms(ttl)).invoke_async(&mut c).await.map_err(err)?;
            Ok(n.max(0) as u64)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn ttl_expiry() {
        let s = MemoryStore::new(10);
        s.set("a", b"1".to_vec(), Duration::from_millis(20)).await.unwrap();
        assert_eq!(s.get("a").await.unwrap().as_deref(), Some(&b"1"[..]));
        tokio::time::sleep(Duration::from_millis(40)).await;
        assert!(s.get("a").await.unwrap().is_none());
    }

    #[tokio::test]
    async fn take_is_single_use() {
        let s = MemoryStore::new(10);
        s.set("a", b"1".to_vec(), Duration::from_secs(10)).await.unwrap();
        assert!(s.take("a").await.unwrap().is_some());
        assert!(s.take("a").await.unwrap().is_none());
    }

    #[tokio::test]
    async fn capacity_is_bounded() {
        let s = MemoryStore::new(2);
        s.set("a", vec![], Duration::from_secs(10)).await.unwrap();
        s.set("b", vec![], Duration::from_secs(10)).await.unwrap();
        assert!(s.set("c", vec![], Duration::from_secs(10)).await.is_err());
        // Overwriting an existing key is fine.
        s.set("a", vec![1], Duration::from_secs(10)).await.unwrap();
        s.set("x", vec![], Duration::from_millis(1)).await.unwrap_err();
        s.delete("b").await.unwrap();
        s.set("c", vec![], Duration::from_millis(1)).await.unwrap();
        tokio::time::sleep(Duration::from_millis(5)).await;
        // Expired entries are purged to make room.
        s.set("d", vec![], Duration::from_secs(10)).await.unwrap();
    }

    #[tokio::test]
    async fn locks_and_counters() {
        let s = MemoryStore::new(10);
        assert!(s.set_if_absent("l", b"t1".to_vec(), Duration::from_secs(5)).await.unwrap());
        assert!(!s.set_if_absent("l", b"t2".to_vec(), Duration::from_secs(5)).await.unwrap());
        assert!(!s.delete_if_equals("l", b"t2").await.unwrap());
        assert!(s.delete_if_equals("l", b"t1").await.unwrap());
        assert_eq!(s.increment("c", Duration::from_secs(5)).await.unwrap(), 1);
        assert_eq!(s.increment("c", Duration::from_secs(5)).await.unwrap(), 2);
        s.set("x", b"abc".to_vec(), Duration::from_secs(5)).await.unwrap();
        assert_eq!(s.increment("x", Duration::from_secs(5)).await.unwrap(), 1);
    }
}
