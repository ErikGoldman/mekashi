//! The program can stop between any two writes. Nobody may be locked out for good after that.

use std::sync::Arc;
use std::sync::atomic::{AtomicI64, Ordering};

use async_trait::async_trait;
use axum::http::StatusCode;
use serde_json::json;
use siem_contracts::interfaces::{Kv, KvKey, KvPage, KvRecord};
use siem_contracts::testing::MemoryKv;
use siem_contracts::{ErrorKind, InterfaceError, Result, Timestamp};

use crate::site::{PASSWORD, Site, code};

const NEW_PASSWORD: &str = "another long password";

/// Reaches the database for this many writes.
pub struct StopsAfter {
    pub kv: Arc<MemoryKv>,
    pub writes_left: AtomicI64,
}

impl StopsAfter {
    fn write(&self) -> Result<()> {
        match self.writes_left.fetch_sub(1, Ordering::SeqCst) > 0 {
            true => Ok(()),
            false => Err(InterfaceError::new(ErrorKind::Retryable, "it stopped")),
        }
    }
}

#[async_trait]
impl Kv for StopsAfter {
    async fn get(&self, key: &KvKey) -> Result<KvRecord> {
        let found = self.kv.get(key).await;
        // So that other requests come between a look and the change that follows.
        tokio::task::yield_now().await;
        found
    }

    async fn put_if_absent(
        &self,
        key: &KvKey,
        value: &str,
        expires_at: Option<&Timestamp>,
    ) -> Result<String> {
        self.write()?;
        self.kv.put_if_absent(key, value, expires_at).await
    }

    async fn compare_and_set(
        &self,
        key: &KvKey,
        version: &str,
        value: &str,
        expires_at: Option<&Timestamp>,
    ) -> Result<String> {
        self.write()?;
        self.kv
            .compare_and_set(key, version, value, expires_at)
            .await
    }

    async fn query(
        &self,
        partition: &str,
        sort_prefix: &str,
        page: Option<&str>,
        limit: usize,
    ) -> Result<KvPage> {
        self.kv.query(partition, sort_prefix, page, limit).await
    }

    async fn batch_get(&self, keys: &[KvKey]) -> Result<Vec<Option<KvRecord>>> {
        self.kv.batch_get(keys).await
    }
}

/// Chooses a password with the link, in a process that stops after so many writes. Returns whether it was done.
async fn accept(site: &Site, code: &str, password: &str, writes: i64) -> bool {
    let stopping = site.in_another_process(Arc::new(StopsAfter {
        kv: site.kv.clone(),
        writes_left: writes.into(),
    }));
    let chosen = json!({ "code": code, "name": "alex", "password": password });
    let answer = stopping.browser().post("/sign-in/link", chosen).await;
    answer.status == StatusCode::NO_CONTENT
}

async fn can_sign_in(site: &Site, password: &str) -> bool {
    let status = site.browser().sign_in("alex", password).await;
    status == StatusCode::NO_CONTENT
}

#[tokio::test]
async fn the_first_person_gets_in_or_gets_a_new_link() {
    for writes in 0.. {
        let site = Site::new();
        let first = site.first_code().await;
        let is_done = accept(&site, &first, PASSWORD, writes).await;
        let new_link = site.sign_in.first_account_link().await.unwrap();
        let can_sign_in = can_sign_in(&site, PASSWORD).await;
        assert_ne!(can_sign_in, new_link.is_some(), "after {writes} writes");
        if is_done {
            assert!(writes > 4);
            return;
        }
    }
}

#[tokio::test]
async fn a_new_password_that_was_cut_off_leaves_one_that_works() {
    for writes in 0.. {
        let site = Site::new();
        let mut alex = site.with_first_person("alex").await;
        site.clock.advance_ms(1);
        let link = alex.post("/api/accounts/alex/password", json!(null)).await;
        let code = code(link.body["link"].as_str().unwrap());
        let is_done = accept(&site, &code, NEW_PASSWORD, writes).await;
        let old = can_sign_in(&site, PASSWORD).await;
        let new = can_sign_in(&site, NEW_PASSWORD).await;
        assert_ne!(old, new, "after {writes} writes");
        if is_done {
            assert!(new && alex.who().await.is_none());
            return;
        }
    }
}
