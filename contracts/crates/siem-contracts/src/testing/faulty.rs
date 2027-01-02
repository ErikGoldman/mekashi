use std::sync::Arc;

use async_trait::async_trait;
use serde_json::Value;

use super::Faults;
use crate::decisions::{
    BatchPlan, BatchStart, Decision, DecisionProgram, ProgramFailure, Services, StageLogic,
    StageProgram,
};
use crate::interfaces::{
    BlobPage, BlobStore, GroupCounts, Kv, KvKey, KvPage, KvRecord, ModelGateway, QueryEngine,
    Queue, RunningCounts, Secrets, SendFailure, Webhooks,
};
use crate::{
    BlobPath, Id, ModelOutcome, ModelRequest, QueryEstimate, QueryPage, QueryRequest, QueryStatus,
    Result, Timestamp,
};

/// Adds faults to anything behind an interface.
pub struct Faulty<T> {
    pub faults: Faults,
    inner: Arc<T>,
}

impl<T> Faulty<T> {
    pub fn new(inner: Arc<T>) -> Self {
        Self {
            faults: Faults::default(),
            inner,
        }
    }

    pub fn with_faults(inner: Arc<T>, faults: Faults) -> Self {
        Self { faults, inner }
    }

    pub fn inner(&self) -> &T {
        &self.inner
    }
}

#[async_trait]
impl<T: BlobStore> BlobStore for Faulty<T> {
    async fn put_new(&self, path: &BlobPath, data: &[u8]) -> Result<()> {
        let work = self.inner.put_new(path, data);
        self.faults.around("blob.put_new", work).await
    }

    async fn get(&self, path: &BlobPath) -> Result<Vec<u8>> {
        self.faults.around("blob.get", self.inner.get(path)).await
    }

    async fn get_range(&self, path: &BlobPath, offset: u64, length: u64) -> Result<Vec<u8>> {
        let work = self.inner.get_range(path, offset, length);
        self.faults.around("blob.get_range", work).await
    }

    async fn list(&self, prefix: &str, page: Option<&str>, limit: usize) -> Result<BlobPage> {
        let work = self.inner.list(prefix, page, limit);
        self.faults.around("blob.list", work).await
    }

    async fn delete(&self, path: &BlobPath) -> Result<()> {
        let work = self.inner.delete(path);
        self.faults.around("blob.delete", work).await
    }
}

#[async_trait]
impl<T: Queue> Queue for Faulty<T> {
    async fn send(&self, body: &str) -> Result<()> {
        self.faults
            .around("queue.send", self.inner.send(body))
            .await
    }

    async fn send_batch(&self, bodies: &[String]) -> Result<Vec<SendFailure>> {
        let work = self.inner.send_batch(bodies);
        self.faults.around("queue.send_batch", work).await
    }
}

#[async_trait]
impl<T: ModelGateway> ModelGateway for Faulty<T> {
    async fn complete(&self, request: &ModelRequest) -> Result<ModelOutcome> {
        let work = self.inner.complete(request);
        self.faults.around("model.complete", work).await
    }

    async fn can_ask(&self, request: &ModelRequest) -> Result<bool> {
        let work = self.inner.can_ask(request);
        self.faults.around("model.can_ask", work).await
    }
}

#[async_trait]
impl<T: QueryEngine> QueryEngine for Faulty<T> {
    async fn estimate(&self, request: &QueryRequest) -> Result<QueryEstimate> {
        let work = self.inner.estimate(request);
        self.faults.around("query.estimate", work).await
    }

    async fn run(&self, request: &QueryRequest) -> Result<Id> {
        self.faults
            .around("query.run", self.inner.run(request))
            .await
    }

    async fn status(&self, query_id: &Id) -> Result<QueryStatus> {
        let work = self.inner.status(query_id);
        self.faults.around("query.status", work).await
    }

    async fn results(&self, query_id: &Id, page: Option<&str>) -> Result<QueryPage> {
        let work = self.inner.results(query_id, page);
        self.faults.around("query.results", work).await
    }

    async fn cancel(&self, query_id: &Id) -> Result<()> {
        let work = self.inner.cancel(query_id);
        self.faults.around("query.cancel", work).await
    }
}

#[async_trait]
impl<T: RunningCounts> RunningCounts for Faulty<T> {
    async fn add(
        &self,
        group: &KvKey,
        more: GroupCounts,
        keep_until: &Timestamp,
    ) -> Result<GroupCounts> {
        let work = self.inner.add(group, more, keep_until);
        self.faults.around("counts.add", work).await
    }
}

#[async_trait]
impl<T: Kv> Kv for Faulty<T> {
    async fn get(&self, key: &KvKey) -> Result<KvRecord> {
        self.faults.around("kv.get", self.inner.get(key)).await
    }

    async fn put_if_absent(
        &self,
        key: &KvKey,
        value: &str,
        expires_at: Option<&Timestamp>,
    ) -> Result<String> {
        let work = self.inner.put_if_absent(key, value, expires_at);
        self.faults.around("kv.put_if_absent", work).await
    }

    async fn compare_and_set(
        &self,
        key: &KvKey,
        expected_version: &str,
        value: &str,
        expires_at: Option<&Timestamp>,
    ) -> Result<String> {
        let work = self
            .inner
            .compare_and_set(key, expected_version, value, expires_at);
        self.faults.around("kv.compare_and_set", work).await
    }

    async fn query(
        &self,
        partition: &str,
        sort_prefix: &str,
        page: Option<&str>,
        limit: usize,
    ) -> Result<KvPage> {
        let work = self.inner.query(partition, sort_prefix, page, limit);
        self.faults.around("kv.query", work).await
    }

    async fn batch_get(&self, keys: &[KvKey]) -> Result<Vec<Option<KvRecord>>> {
        let work = self.inner.batch_get(keys);
        self.faults.around("kv.batch_get", work).await
    }
}

#[async_trait]
impl<T: Secrets> Secrets for Faulty<T> {
    async fn get(&self, name: &str) -> Result<String> {
        self.faults
            .around("secrets.get", self.inner.get(name))
            .await
    }
}

#[async_trait]
impl<T: Webhooks> Webhooks for Faulty<T> {
    async fn post(&self, url: &str, authorization: Option<&str>, body: &Value) -> Result<()> {
        let work = self.inner.post(url, authorization, body);
        self.faults.around("webhooks.post", work).await
    }

    async fn is_there(&self, url: &str) -> Result<()> {
        let work = self.inner.is_there(url);
        self.faults.around("webhooks.is_there", work).await
    }
}

#[async_trait]
impl<D: Decision, T: DecisionProgram<D>> DecisionProgram<D> for Faulty<T> {
    async fn ask(&self, question: &D::Question) -> std::result::Result<D::Answer, ProgramFailure> {
        let work = async { Ok(self.inner.ask(question).await) };
        self.faults
            .around(D::PROGRAM, work)
            .await
            .unwrap_or(Err(ProgramFailure::Stopped))
    }
}

/// Disturbs a run as a whole. The services disturb each call.
#[async_trait]
impl<S: StageLogic, T: StageProgram<S>> StageProgram<S> for Faulty<T> {
    async fn run(
        &self,
        start: &BatchStart,
        services: &mut dyn Services<S>,
    ) -> std::result::Result<BatchPlan, ProgramFailure> {
        let work = async { Ok(self.inner.run(start, services).await) };
        self.faults
            .around(S::PROGRAM, work)
            .await
            .unwrap_or(Err(ProgramFailure::Stopped))
    }
}
