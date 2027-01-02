use std::sync::Arc;

use async_trait::async_trait;
use siem_contracts::decisions::IngestStepKind::{BodyDeleted, BodyMarked, BodySaved};
use siem_contracts::interfaces::{
    BlobPage, BlobStore, Disposition, Handler, Kv, KvKey, KvPage, KvRecord, Message, Queue,
    SendFailure,
};
use siem_contracts::table_parts::TablePart;
use siem_contracts::{
    BlobPath, RawObjectStatus, Result, SnapshotId, TableName, TidiedFiles, Timestamp,
};
use storage::{Commit, ListedCommits, Tables};

use super::raw_files::record_ids;
use super::{Journal, Note};
use crate::headers_in;

/// A store that also writes to the journal.
pub struct Recorded<T> {
    pub inner: Arc<T>,
    pub journal: Arc<Journal>,
}

#[async_trait]
impl<T: Tables> Tables for Recorded<T> {
    async fn listed_commits(&self, table: TablePart) -> Result<ListedCommits> {
        self.inner.listed_commits(table).await
    }

    async fn commit(&self, commit: &Commit) -> Result<SnapshotId> {
        let result = self.inner.commit(commit).await;
        if commit.table.table == TableName::Events {
            let landed = result.as_ref().ok().cloned();
            self.journal
                .commits
                .of(commit.table.part)
                .tried(commit, landed);
        }
        result
    }

    async fn swap_files(&self, table: TablePart, files: &[TidiedFiles]) -> Result<()> {
        // The table is in memory, so nobody else comes in between.
        let base = self.inner.listed_commits(table).await?.head;
        self.inner.swap_files(table, files).await?;
        let head = self.inner.listed_commits(table).await?.head;
        if table.table == TableName::Events && head != base {
            self.journal
                .commits
                .of(table.part)
                .swapped_files(base, head);
        }
        Ok(())
    }

    async fn files_outside(&self, table: TablePart, files: Vec<BlobPath>) -> Result<Vec<BlobPath>> {
        self.inner.files_outside(table, files).await
    }
}

#[async_trait]
impl<T: BlobStore> BlobStore for Recorded<T> {
    async fn put_new(&self, path: &BlobPath, data: &[u8]) -> Result<()> {
        self.inner.put_new(path, data).await?;
        if path.starts_with("inbox/") {
            self.journal.logs.body(BodySaved, path);
        } else if path.starts_with("raw/") {
            let headers = headers_in(data);
            self.journal.logs.file_saved(path, record_ids(&headers));
            self.journal.raw_files.saved(path, headers);
        }
        Ok(())
    }

    async fn get(&self, path: &BlobPath) -> Result<Vec<u8>> {
        self.inner.get(path).await
    }

    async fn get_range(&self, path: &BlobPath, offset: u64, length: u64) -> Result<Vec<u8>> {
        self.inner.get_range(path, offset, length).await
    }

    async fn list(&self, prefix: &str, page: Option<&str>, limit: usize) -> Result<BlobPage> {
        self.inner.list(prefix, page, limit).await
    }

    async fn delete(&self, path: &BlobPath) -> Result<()> {
        self.inner.delete(path).await?;
        if path.starts_with("inbox/") {
            self.journal.logs.body(BodyDeleted, path);
        } else if path.starts_with("raw/") {
            self.journal.raw_files.deleted(path);
        } else if path.starts_with("tables/siem/events") {
            self.journal.event_files.deleted(path);
        } else if !path.starts_with("tables/replaced/") {
            panic!("no protocol says anything about deleting {path:?}");
        }
        Ok(())
    }
}

#[async_trait]
impl<T: Kv> Kv for Recorded<T> {
    async fn get(&self, key: &KvKey) -> Result<KvRecord> {
        self.inner.get(key).await
    }

    async fn put_if_absent(
        &self,
        key: &KvKey,
        value: &str,
        expires_at: Option<&Timestamp>,
    ) -> Result<String> {
        let version = self.inner.put_if_absent(key, value, expires_at).await?;
        if let Ok(status) = serde_json::from_str::<RawObjectStatus>(value) {
            self.journal.logs.status_created(&status.raw_object.path);
            self.journal.raw_files.noted(status.raw_object);
        } else if value.starts_with("inbox/") {
            let path = BlobPath::try_from(value).unwrap();
            self.journal.logs.body(BodyMarked, &path);
        }
        self.journal.on_the_way.written(key, value);
        Ok(version)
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
        let version = work.await?;
        self.journal.on_the_way.written(key, value);
        Ok(version)
    }

    async fn query(
        &self,
        partition: &str,
        sort_prefix: &str,
        page: Option<&str>,
        limit: usize,
    ) -> Result<KvPage> {
        self.inner.query(partition, sort_prefix, page, limit).await
    }

    async fn batch_get(&self, keys: &[KvKey]) -> Result<Vec<Option<KvRecord>>> {
        self.inner.batch_get(keys).await
    }
}

pub struct RecordedQueue<Q> {
    pub inner: Arc<Q>,
    pub journal: Arc<Journal>,
    pub sent: Note,
}

#[async_trait]
impl<Q: Queue> Queue for RecordedQueue<Q> {
    async fn send(&self, body: &str) -> Result<()> {
        self.inner.send(body).await?;
        (self.sent)(&self.journal, body);
        Ok(())
    }

    async fn send_batch(&self, bodies: &[String]) -> Result<Vec<SendFailure>> {
        let failures = self.inner.send_batch(bodies).await?;
        for (index, body) in bodies.iter().enumerate() {
            if !failures.iter().any(|failure| failure.index == index) {
                (self.sent)(&self.journal, body);
            }
        }
        Ok(failures)
    }
}

/// Notes which messages the queue drops because their stage is done with them.
pub struct RecordedHandler<'a> {
    pub inner: &'a dyn Handler,
    pub journal: &'a Journal,
    pub finished: Note,
}

#[async_trait]
impl Handler for RecordedHandler<'_> {
    async fn handle(&self, messages: &[Message]) -> Disposition {
        let disposition = self.inner.handle(messages).await;
        // The queue keeps all messages if one is missing.
        if disposition.lists_each_once(messages) {
            for message in messages {
                if disposition.succeeded.contains(&message.message_id) {
                    (self.finished)(self.journal, &message.body);
                }
            }
        }
        disposition
    }
}
