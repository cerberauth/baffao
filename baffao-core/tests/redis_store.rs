//! `RedisStore` conformance test. Runs only when `BAFFAO_TEST_REDIS_URL` is set, e.g.
//! `BAFFAO_TEST_REDIS_URL=redis://127.0.0.1:6379 cargo test -p baffao-core --features redis`.
#![cfg(feature = "redis")]

use std::time::Duration;

use baffao_core::store::{KvStore, RedisStore};

#[tokio::test]
async fn redis_store_conformance() {
    let Ok(url) = std::env::var("BAFFAO_TEST_REDIS_URL") else {
        eprintln!("BAFFAO_TEST_REDIS_URL not set, skipping");
        return;
    };
    let prefix = format!("baffao-test:{}:", baffao_core::crypto::random_token(8));
    let s = RedisStore::connect(&url, prefix).await.unwrap();
    s.ping().await.unwrap();

    s.set("a", b"1".to_vec(), Duration::from_millis(200)).await.unwrap();
    assert_eq!(s.get("a").await.unwrap().as_deref(), Some(&b"1"[..]));
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(s.get("a").await.unwrap().is_none(), "TTL expiry");

    s.set("t", b"x".to_vec(), Duration::from_secs(10)).await.unwrap();
    assert!(s.take("t").await.unwrap().is_some());
    assert!(s.take("t").await.unwrap().is_none(), "take is single use");

    assert!(s.set_if_absent("l", b"v1".to_vec(), Duration::from_secs(10)).await.unwrap());
    assert!(!s.set_if_absent("l", b"v2".to_vec(), Duration::from_secs(10)).await.unwrap());
    assert!(!s.delete_if_equals("l", b"v2").await.unwrap());
    assert!(s.delete_if_equals("l", b"v1").await.unwrap());

    assert_eq!(s.increment("c", Duration::from_secs(10)).await.unwrap(), 1);
    assert_eq!(s.increment("c", Duration::from_secs(10)).await.unwrap(), 2);
    s.delete("c").await.unwrap();
    assert_eq!(s.increment("c", Duration::from_secs(10)).await.unwrap(), 1);
    s.delete("c").await.unwrap();
}
