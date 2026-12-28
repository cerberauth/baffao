//! `KvStore` contract, shared by every store implementation.
//!
//! The in-memory store always runs. Redis runs when `BAFFAO_TEST_REDIS_URL` is set and
//! PostgreSQL when `BAFFAO_TEST_POSTGRES_URL` is set, e.g.
//! `BAFFAO_TEST_REDIS_URL=redis://127.0.0.1:6379 BAFFAO_TEST_POSTGRES_URL=postgres://postgres:pw@127.0.0.1/baffao
//! cargo test -p baffao-core --all-features --test store_contract`.

use std::sync::Arc;
use std::time::Duration;

use baffao_core::store::{KvStore, MemoryStore};

#[cfg(any(feature = "redis", feature = "postgres"))]
fn test_prefix() -> String {
    format!("baffao-test:{}:", baffao_core::crypto::random_token(8))
}

/// Lifetime of the entries that must expire. The operations expecting such an entry to be
/// alive have to reach the store within it, so keep it well above a slow database write.
const SHORT_TTL: Duration = Duration::from_secs(1);
/// Long enough for a `SHORT_TTL` entry to have expired.
const PAST_SHORT_TTL: Duration = Duration::from_millis(1200);

async fn contract(s: Arc<dyn KvStore>) {
    // TTL expiry: expired entries are never returned by any operation.
    s.set("a", b"1".to_vec(), SHORT_TTL).await.unwrap();
    assert_eq!(s.get("a").await.unwrap().as_deref(), Some(&b"1"[..]));
    tokio::time::sleep(PAST_SHORT_TTL).await;
    assert!(s.get("a").await.unwrap().is_none(), "TTL expiry");
    assert!(s.take("a").await.unwrap().is_none(), "expired entries cannot be taken");
    assert!(!s.delete_if_equals("a", b"1").await.unwrap(), "expired entries cannot be deleted conditionally");
    assert!(s.set_if_absent("a", b"2".to_vec(), Duration::from_secs(10)).await.unwrap(), "expired entries are absent");
    assert_eq!(s.get("a").await.unwrap().as_deref(), Some(&b"2"[..]));

    // Overwrite.
    s.set("a", b"3".to_vec(), Duration::from_secs(10)).await.unwrap();
    assert_eq!(s.get("a").await.unwrap().as_deref(), Some(&b"3"[..]));
    s.delete("a").await.unwrap();
    assert!(s.get("a").await.unwrap().is_none());
    s.delete("missing").await.unwrap();

    // Binary values.
    let binary: Vec<u8> = (0..=255).collect();
    s.set("bin", binary.clone(), Duration::from_secs(10)).await.unwrap();
    assert_eq!(s.get("bin").await.unwrap(), Some(binary));

    // Single-use take.
    s.set("t", b"x".to_vec(), Duration::from_secs(10)).await.unwrap();
    assert!(s.take("t").await.unwrap().is_some());
    assert!(s.take("t").await.unwrap().is_none(), "take is single use");

    // Locks.
    assert!(s.set_if_absent("l", b"v1".to_vec(), Duration::from_secs(10)).await.unwrap());
    assert!(!s.set_if_absent("l", b"v2".to_vec(), Duration::from_secs(10)).await.unwrap());
    assert_eq!(s.get("l").await.unwrap().as_deref(), Some(&b"v1"[..]), "a live entry is not replaced");
    assert!(!s.delete_if_equals("l", b"v2").await.unwrap());
    assert!(s.delete_if_equals("l", b"v1").await.unwrap());
    assert!(s.get("l").await.unwrap().is_none());

    // Counters keep the TTL of their first increment.
    assert_eq!(s.increment("c", SHORT_TTL).await.unwrap(), 1);
    assert_eq!(s.increment("c", Duration::from_secs(10)).await.unwrap(), 2);
    tokio::time::sleep(PAST_SHORT_TTL).await;
    assert_eq!(s.increment("c", Duration::from_secs(10)).await.unwrap(), 1, "expired counters restart");
    s.delete("c").await.unwrap();
    assert_eq!(s.increment("c", Duration::from_secs(10)).await.unwrap(), 1);
    s.delete("c").await.unwrap();

    // Concurrency: one lock winner, one taker, no lost increments.
    let mut lock_tasks = Vec::new();
    let mut take_tasks = Vec::new();
    let mut incr_tasks = Vec::new();
    s.set("once", b"x".to_vec(), Duration::from_secs(10)).await.unwrap();
    for i in 0..16u8 {
        let st = s.clone();
        lock_tasks.push(tokio::spawn(async move {
            st.set_if_absent("race", vec![i], Duration::from_secs(10)).await.unwrap()
        }));
        let st = s.clone();
        take_tasks.push(tokio::spawn(async move { st.take("once").await.unwrap().is_some() }));
        let st = s.clone();
        incr_tasks.push(tokio::spawn(async move { st.increment("n", Duration::from_secs(10)).await.unwrap() }));
    }
    let mut winners = 0;
    for t in lock_tasks {
        winners += usize::from(t.await.unwrap());
    }
    let mut takers = 0;
    for t in take_tasks {
        takers += usize::from(t.await.unwrap());
    }
    let mut counts = Vec::new();
    for t in incr_tasks {
        counts.push(t.await.unwrap());
    }
    counts.sort_unstable();
    assert_eq!(winners, 1, "exactly one set_if_absent wins");
    assert_eq!(takers, 1, "exactly one take gets the value");
    assert_eq!(counts, (1..=16).collect::<Vec<u64>>(), "increments are atomic");
    for k in ["race", "n", "bin"] {
        s.delete(k).await.unwrap();
    }
}

#[tokio::test]
async fn memory_store_contract() {
    contract(Arc::new(MemoryStore::new(1000))).await;
}

#[cfg(feature = "redis")]
#[tokio::test]
async fn redis_store_contract() {
    let Ok(url) = std::env::var("BAFFAO_TEST_REDIS_URL") else {
        eprintln!("BAFFAO_TEST_REDIS_URL not set, skipping");
        return;
    };
    let s = baffao_core::store::RedisStore::connect(&url, test_prefix()).await.unwrap();
    s.ping().await.unwrap();
    contract(Arc::new(s)).await;
}

#[cfg(feature = "postgres")]
#[tokio::test]
async fn postgres_store_contract() {
    use baffao_core::store::{PostgresOptions, PostgresStore, POSTGRES_MIGRATIONS};

    let Ok(url) = std::env::var("BAFFAO_TEST_POSTGRES_URL") else {
        eprintln!("BAFFAO_TEST_POSTGRES_URL not set, skipping");
        return;
    };
    let options = PostgresOptions { require_tls: false, ..Default::default() };
    assert!(
        PostgresStore::connect(&url, "x", PostgresOptions::default()).await.is_err() || url.contains("sslmode=require"),
        "plain connections are refused when TLS is required"
    );
    let s = PostgresStore::connect(&url, test_prefix(), options).await.unwrap();
    s.migrate().await.unwrap();
    assert!(s.pending_migrations().await.unwrap().is_empty());
    assert!(s.migrate().await.unwrap().is_empty(), "migrations are idempotent");
    assert_eq!(POSTGRES_MIGRATIONS.len(), 1);
    contract(Arc::new(s.clone())).await;

    s.set("purge-me", vec![1], Duration::from_millis(1)).await.unwrap();
    tokio::time::sleep(Duration::from_millis(20)).await;
    assert!(s.purge_expired().await.unwrap() >= 1);
}
